require "kemal"
require "json"
require "socket"
require "crypto/bcrypt/password"
require "random/secure"

# --- Models & Parsers ---

struct AccessEvent
  include JSON::Serializable

  property type : String = "access"
  property ip : String
  property time : String
  property method : String
  property path : String
  property status : Int32
  property bytes : Int64
  property referer : String
  property user_agent : String
  property is_bot : Bool

  def initialize(
    @ip : String,
    @time : String,
    @method : String,
    @path : String,
    @status : Int32,
    @bytes : Int64,
    @referer : String,
    @user_agent : String,
    @is_bot : Bool
  )
  end
end

struct ErrorEvent
  include JSON::Serializable

  property type : String = "error"
  property time : String
  property level : String
  property message : String
  property client : String?
  property server : String?

  def initialize(
    @time : String,
    @level : String,
    @message : String,
    @client : String? = nil,
    @server : String? = nil
  )
  end
end

module LogParser
  # Standard Nginx combined log:
  # $remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent"
  ACCESS_REGEX = /^(\S+) \S+ \S+ \[([^\]]+)\] "(?:([A-Z]+) (\S+)(?: [^"]*)?|([^"]*))" (\d+) (\d+) "(.*?)" "(.*?)"$/

  # Error log format:
  # 2026/11/05 03:33:14 [error] 2970640#2970640: *326004 access forbidden by rule, client: 185.254.97.77, server: hooks.micutu.com, request: "GET / HTTP/1.1", host: "hooks.micutu.com"
  ERROR_REGEX = /^(\d{4}\/\d{2}\/\d{2} \d{2}:\d{2}:\d{2}) \[(\w+)\] (?:\d+#\d+: \*\d+ )?(.*)$/
  CLIENT_REGEX = /client:\s*([0-9a-fA-F:.]+)/
  SERVER_REGEX = /server:\s*([a-zA-Z0-9.-]+)/

  BOT_PATTERNS = [
    "bot", "crawler", "spider", "slurp", "googlebot", "bingbot", "yandex",
    "duckduckgo", "baidu", "semrush", "ahrefs", "curl", "wget", "python",
    "nmap", "sqlmap", "nikto", "masscan", "censys", "zgrab"
  ]

  def self.parse_access(line : String) : AccessEvent?
    if m = ACCESS_REGEX.match(line)
      method = m[3]? || "GET"
      path = m[4]? || (m[5]?.presence || "/")
      status = m[6].to_i? || 200
      bytes = m[7].to_i64? || 0_i64
      referer = m[8]
      ua = m[9]
      
      ua_lower = ua.downcase
      is_bot = BOT_PATTERNS.any? { |p| ua_lower.includes?(p) }

      AccessEvent.new(
        ip: m[1],
        time: m[2],
        method: method,
        path: path,
        status: status,
        bytes: bytes,
        referer: referer,
        user_agent: ua,
        is_bot: is_bot
      )
    else
      nil
    end
  end

  def self.parse_error(line : String) : ErrorEvent
    if m = ERROR_REGEX.match(line)
      time_str = m[1]
      level = m[2]
      detail = m[3]
      client = CLIENT_REGEX.match(detail).try &.[1]?
      server = SERVER_REGEX.match(detail).try &.[1]?
      ErrorEvent.new(time: time_str, level: level, message: detail, client: client, server: server)
    else
      ErrorEvent.new(time: Time.utc.to_s, level: "error", message: line)
    end
  end
end

# --- In-Memory Ring Buffer ---

class RingBuffer(T)
  def initialize(@capacity : Int32)
    @buffer = Array(T).new(@capacity)
    @mutex = Mutex.new
  end

  def push(item : T)
    @mutex.synchronize do
      if @buffer.size >= @capacity
        @buffer.shift
      end
      @buffer << item
    end
  end

  def all : Array(T)
    @mutex.synchronize { @buffer.dup }
  end

  def size : Int32
    @mutex.synchronize { @buffer.size }
  end
end

ACCESS_BUFFER = RingBuffer(AccessEvent).new(300)
ERROR_BUFFER = RingBuffer(ErrorEvent).new(50)

# --- Rate Limiter for Login Protection ---

class RateLimiter
  record Attempt, count : Int32, first_attempt : Time, blocked_until : Time?

  MAX_ATTEMPTS = 5
  WINDOW = 10.minutes
  LOCKOUT_DURATION = 5.minutes

  def initialize
    @attempts = Hash(String, Attempt).new
    @mutex = Mutex.new
  end

  def check(ip : String) : Tuple(Bool, Int32)
    now = Time.utc
    @mutex.synchronize do
      if att = @attempts[ip]?
        if blocked = att.blocked_until
          if now < blocked
            remaining = (blocked - now).total_seconds.ceil.to_i
            return {true, remaining}
          else
            # Lockout expired, reset counter
            @attempts[ip] = Attempt.new(count: 0, first_attempt: now, blocked_until: nil)
            return {false, 0}
          end
        elsif now - att.first_attempt > WINDOW
          # Window expired, reset
          @attempts[ip] = Attempt.new(count: 0, first_attempt: now, blocked_until: nil)
          return {false, 0}
        end
      end
      {false, 0}
    end
  end

  def record_failure(ip : String)
    now = Time.utc
    @mutex.synchronize do
      att = @attempts[ip]?
      if att.nil? || (now - att.first_attempt > WINDOW)
        @attempts[ip] = Attempt.new(count: 1, first_attempt: now, blocked_until: nil)
      else
        new_count = att.count + 1
        blocked = new_count >= MAX_ATTEMPTS ? (now + LOCKOUT_DURATION) : nil
        @attempts[ip] = Attempt.new(count: new_count, first_attempt: att.first_attempt, blocked_until: blocked)
      end
    end
  end

  def record_success(ip : String)
    @mutex.synchronize { @attempts.delete(ip) }
  end

  def prune
    now = Time.utc
    @mutex.synchronize do
      @attempts.reject! do |_, att|
        if blocked = att.blocked_until
          now >= blocked
        else
          now - att.first_attempt > WINDOW
        end
      end
    end
  end
end

RATE_LIMITER = RateLimiter.new

# --- Session Manager with TTL ---

class SessionManager
  record Session, token : String, username : String, created_at : Time, ip : String, user_agent : String, last_seen : Time

  SESSION_TTL = 24.hours

  def initialize
    @sessions = Hash(String, Session).new
    @mutex = Mutex.new
  end

  def create(username : String, ip : String, user_agent : String) : String
    token = Random::Secure.hex(32)
    now = Time.utc
    session = Session.new(
      token: token,
      username: username,
      created_at: now,
      ip: ip,
      user_agent: user_agent,
      last_seen: now
    )
    @mutex.synchronize { @sessions[token] = session }
    token
  end

  def valid?(token : String?) : Bool
    return false if token.nil? || token.empty?
    now = Time.utc
    @mutex.synchronize do
      if session = @sessions[token]?
        if (now - session.created_at) > SESSION_TTL
          @sessions.delete(token)
          false
        else
          @sessions[token] = Session.new(
            token: session.token,
            username: session.username,
            created_at: session.created_at,
            ip: session.ip,
            user_agent: session.user_agent,
            last_seen: now
          )
          true
        end
      else
        false
      end
    end
  end

  def destroy(token : String?)
    return if token.nil?
    @mutex.synchronize { @sessions.delete(token) }
  end

  def prune_expired
    now = Time.utc
    @mutex.synchronize do
      @sessions.reject! { |_, sess| (now - sess.created_at) > SESSION_TTL }
    end
  end
end

SESSION_MANAGER = SessionManager.new

# --- WebSocket Hub with Dead Socket Cleanup & Heartbeat ---

class WebSocketHub
  def initialize
    @sockets = Set(HTTP::WebSocket).new
    @mutex = Mutex.new
  end

  def add(socket : HTTP::WebSocket)
    @mutex.synchronize { @sockets.add(socket) }
  end

  def remove(socket : HTTP::WebSocket)
    @mutex.synchronize { @sockets.delete(socket) }
  end

  def broadcast(message : String)
    dead = [] of HTTP::WebSocket
    @mutex.synchronize do
      @sockets.each do |socket|
        begin
          socket.send(message)
        rescue
          dead << socket
        end
      end
      dead.each { |s| @sockets.delete(s) }
    end
  end

  def size : Int32
    @mutex.synchronize { @sockets.size }
  end
end

WS_HUB = WebSocketHub.new

# --- Helper Methods ---

def app_log(msg : String)
  puts "[#{Time.local}] #{msg}"
end

def client_ip(env : HTTP::Server::Context) : String
  if cf_ip = env.request.headers["CF-Connecting-IP"]?
    return cf_ip.strip unless cf_ip.empty?
  end
  if xff = env.request.headers["X-Forwarded-For"]?
    first = xff.split(',').first?.try(&.strip)
    return first if first && !first.empty?
  end
  if x_real = env.request.headers["X-Real-IP"]?
    return x_real.strip unless x_real.empty?
  end
  if remote = env.request.remote_address
    case remote
    when Socket::IPAddress
      return remote.address
    else
      return remote.to_s.split(':').first? || "127.0.0.1"
    end
  end
  "127.0.0.1"
end

# --- Pre-seed Buffers from Log Files ---

def preseed_buffers
  access_path = "/var/log/nginx/access.log"
  if File.exists?(access_path)
    begin
      lines = `tail -n 200 #{access_path}`.lines
      lines.each do |line|
        if event = LogParser.parse_access(line)
          ACCESS_BUFFER.push(event)
        end
      end
      app_log "Pre-seeded #{ACCESS_BUFFER.size} access events."
    rescue ex
      app_log "Notice: Could not pre-seed access logs: #{ex.message}"
    end
  end

  error_path = "/var/log/nginx/error.log"
  if File.exists?(error_path)
    begin
      lines = `tail -n 20 #{error_path}`.lines
      lines.each do |line|
        trimmed = line.strip
        next if trimmed.empty?
        ERROR_BUFFER.push(LogParser.parse_error(trimmed))
      end
      app_log "Pre-seeded #{ERROR_BUFFER.size} error events."
    rescue ex
      app_log "Notice: Could not pre-seed error logs: #{ex.message}"
    end
  end
end

# --- Real-Time Log Tailing in Resilient Fibers ---

def tail_log(file_path : String, is_error : Bool)
  loop do
    unless File.exists?(file_path)
      app_log "Log file #{file_path} not found. Retrying in 5 seconds."
      sleep 5.seconds
      next
    end

    app_log "Tailing #{file_path} started."
    begin
      Process.run("tail", ["-F", "-n", "0", file_path]) do |proc|
        io = proc.output
        while line = io.gets
          trimmed = line.strip
          next if trimmed.empty?

          if is_error
            error_event = LogParser.parse_error(trimmed)
            ERROR_BUFFER.push(error_event)
            WS_HUB.broadcast(error_event.to_json)
          else
            if access_event = LogParser.parse_access(trimmed)
              ACCESS_BUFFER.push(access_event)
              WS_HUB.broadcast(access_event.to_json)
            end
          end
        end
      end
    rescue ex
      app_log "Tail process exited for #{file_path}: #{ex.message}. Restarting in 2s..."
    end
    sleep 2.seconds
  end
end

# --- Background Maintenance Tasks ---

spawn do
  loop do
    sleep 30.seconds
    # Heartbeat to keep Cloudflare tunnels and browser sockets active
    payload = {
      type: "heartbeat",
      timestamp: Time.utc.to_unix,
      viewers: WS_HUB.size
    }.to_json
    WS_HUB.broadcast(payload)
  end
end

spawn do
  loop do
    sleep 15.minutes
    SESSION_MANAGER.prune_expired
    RATE_LIMITER.prune
  end
end

# --- Kemal Configuration ---

Kemal.config.env = "production"
Kemal.config.public_folder = "./public"
Kemal.config.host_binding = "127.0.0.1"

# Restrict allowed origins for WebSocket connections
Kemal.config.websocket_allowed_origins = [
  "crystal.micutu.com",
  "https://crystal.micutu.com",
  "http://127.0.0.1:8070",
  "127.0.0.1:8070",
  "localhost:8070",
  "localhost"
]

# --- Authentication Filter ---

PUBLIC_STATIC_PREFIXES = [
  "/login",
  "/health",
  "/style.css",
  "/app.js",
  "/vendor/",
  "/favicon.svg",
  "/favicon.ico",
  "/manifest.json"
]

before_all do |env|
  path = env.request.path
  
  is_public = PUBLIC_STATIC_PREFIXES.any? { |prefix| path == prefix || path.starts_with?(prefix) }

  unless is_public
    cookie = env.request.cookies["auth"]?
    authenticated = cookie ? SESSION_MANAGER.valid?(cookie.value) : false

    unless authenticated
      if path == "/live"
        halt env, status_code: 403, response: "Forbidden"
      else
        env.redirect "/login"
        halt env, status_code: 302, response: ""
      end
    end
  end
end

# --- HTTP Routes ---

get "/health" do |env|
  env.response.content_type = "application/json"
  {
    status: "ok",
    service: "crystal-traffic-analyzer",
    active_viewers: WS_HUB.size,
    buffered_events: ACCESS_BUFFER.size,
    timestamp: Time.utc.to_unix
  }.to_json
end

get "/login" do |env|
  cookie = env.request.cookies["auth"]?
  if cookie && SESSION_MANAGER.valid?(cookie.value)
    env.redirect "/"
    next ""
  end

  env.response.content_type = "text/html; charset=utf-8"
  File.read("./src/login.html")
end

post "/login" do |env|
  ip = client_ip(env)
  blocked, remaining = RATE_LIMITER.check(ip)

  if blocked
    app_log "Login blocked for IP #{ip} (cooldown remaining: #{remaining}s)"
    env.response.status_code = 429
    env.response.content_type = "text/html; charset=utf-8"
    msg = "Too many failed attempts. Try again in #{remaining} seconds."
    next File.read("./src/login.html")
        .sub(%{<div class="error-msg" id="error-msg">Invalid username or password.</div>},
             %{<div class="error-msg" id="error-msg" style="display:block;">#{msg}</div>})
  end

  username = env.params.body["username"]?
  password = env.params.body["password"]?
  user_agent = env.request.headers["User-Agent"]? || "Unknown"

  admin_user = ENV["ADMIN_USER"]?
  admin_hash = ENV["ADMIN_PASS_HASH"]?
  authenticated = false

  if admin_user && admin_hash && username == admin_user && (pw = password)
    begin
      authenticated = Crypto::Bcrypt::Password.new(admin_hash).verify(pw)
    rescue
      authenticated = false
    end
  end

  if authenticated
    RATE_LIMITER.record_success(ip)
    token = SESSION_MANAGER.create(username.to_s, ip, user_agent)
    env.response.cookies << HTTP::Cookie.new("auth", token, path: "/", http_only: true, secure: true, extension: "SameSite=Strict")
    app_log "Login success for #{username} from IP #{ip}."
    env.redirect "/"
  else
    RATE_LIMITER.record_failure(ip)
    app_log "Login failed for username '#{username}' from IP #{ip}."
    env.response.status_code = 401
    env.response.content_type = "text/html; charset=utf-8"
    File.read("./src/login.html")
        .sub(%{<div class="error-msg" id="error-msg">},
             %{<div class="error-msg" id="error-msg" style="display:block;">})
  end
end

get "/logout" do |env|
  if cookie = env.request.cookies["auth"]?
    SESSION_MANAGER.destroy(cookie.value)
  end
  env.response.cookies << HTTP::Cookie.new("auth", "", path: "/", http_only: true, secure: true, extension: "SameSite=Strict", expires: Time.utc(1970, 1, 1))
  env.redirect "/login"
end

get "/api/status" do |env|
  env.response.content_type = "application/json"
  {
    status: "ok",
    active_viewers: WS_HUB.size,
    buffered_access_events: ACCESS_BUFFER.size,
    buffered_error_events: ERROR_BUFFER.size,
    timestamp: Time.utc.to_s
  }.to_json
end

ws "/live" do |socket|
  WS_HUB.add(socket)
  
  # Send initial batch payload
  initial_payload = {
    type: "init",
    access_history: ACCESS_BUFFER.all,
    error_history: ERROR_BUFFER.all,
    viewers: WS_HUB.size
  }.to_json
  
  begin
    socket.send(initial_payload)
  rescue
    WS_HUB.remove(socket)
  end

  socket.on_message do |msg|
    if msg == "pong" || msg == "ping"
      # Heartbeat reply
    end
  end

  socket.on_close do
    WS_HUB.remove(socket)
  end
end

get "/" do |env|
  env.response.content_type = "text/html; charset=utf-8"
  File.read("./src/index.html")
end

get "/index.html" do |env|
  env.redirect "/"
end

# --- Port Allocation & Startup ---

def find_free_port(start_port : Int32)
  port = start_port
  while true
    begin
      server = TCPServer.new("127.0.0.1", port)
      server.close
      return port
    rescue Socket::BindError
      port += 1
    end
  end
end

unless ENV["CRYSTAL_ENV"]? == "test"
  preseed_buffers
  spawn tail_log("/var/log/nginx/access.log", false)
  spawn tail_log("/var/log/nginx/error.log", true)

  port = ENV["PORT"]?.try(&.to_i?) || 8070
  free_port = find_free_port(port)
  app_log "Crystal Traffic Analyzer listening on http://127.0.0.1:#{free_port}"

  Kemal.config.port = free_port
  Kemal.run
end
