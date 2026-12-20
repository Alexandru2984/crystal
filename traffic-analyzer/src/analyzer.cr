require "kemal"
require "json"
require "socket"
require "crypto/bcrypt/password"
require "crypto/subtle"
require "html"
require "random/secure"
require "uri"
require "./security"
require "./security_center"
require "./detection"
require "./telemetry"
require "./trends"

# --- Models & Parsers ---

struct ThreatEvaluation
  include JSON::Serializable

  property is_threat : Bool
  property score : Int32
  property tag : String?
  property reason : String?

  def initialize(
    @is_threat : Bool = false,
    @score : Int32 = 0,
    @tag : String? = nil,
    @reason : String? = nil,
  )
  end
end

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
  property threat_score : Int32
  property threat_tag : String?
  property threat_reason : String?

  def initialize(
    @ip : String,
    @time : String,
    @method : String,
    @path : String,
    @status : Int32,
    @bytes : Int64,
    @referer : String,
    @user_agent : String,
    @is_bot : Bool,
    @threat_score : Int32 = 0,
    @threat_tag : String? = nil,
    @threat_reason : String? = nil,
  )
  end
end

struct ThreatEvent
  include JSON::Serializable

  property type : String = "threat"
  property ip : String
  property time : String
  property method : String
  property path : String
  property status : Int32
  property score : Int32
  property tag : String
  property reason : String
  property user_agent : String

  def initialize(
    @ip : String,
    @time : String,
    @method : String,
    @path : String,
    @status : Int32,
    @score : Int32,
    @tag : String,
    @reason : String,
    @user_agent : String,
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
    @server : String? = nil,
  )
  end
end

struct IpProfile
  include JSON::Serializable

  property ip : String
  property total_requests : Int32
  property total_errors : Int32
  property threat_count : Int32
  property max_threat_score : Int32
  property recent_paths : Array(String)
  property user_agents : Array(String)
  property first_seen : String
  property last_seen : String
  property threat_tags : Array(String)

  def initialize(
    @ip : String,
    @total_requests : Int32,
    @total_errors : Int32,
    @threat_count : Int32,
    @max_threat_score : Int32,
    @recent_paths : Array(String),
    @user_agents : Array(String),
    @first_seen : String,
    @last_seen : String,
    @threat_tags : Array(String),
  )
  end
end

# --- Velocity Tracker (DoS / Burst Detection) ---

class VelocityTracker
  BURST_THRESHOLD = 25
  WINDOW          = 5.seconds

  def initialize(@capacity = 4096)
    @ip_timestamps = Hash(String, Array(Time)).new
    @mutex = Mutex.new
  end

  def record(ip : String) : Tuple(Bool, Int32)
    now = Time.utc
    @mutex.synchronize do
      times = @ip_timestamps.delete(ip) || Array(Time).new
      @ip_timestamps.delete(@ip_timestamps.keys.first) if @ip_timestamps.size >= @capacity
      times.reject! { |t| (now - t) > WINDOW }
      times.shift if times.size >= BURST_THRESHOLD
      times << now
      @ip_timestamps[ip] = times
      is_burst = times.size >= BURST_THRESHOLD
      {is_burst, times.size}
    end
  end

  def prune
    now = Time.utc
    @mutex.synchronize do
      @ip_timestamps.reject! do |_, times|
        times.reject! { |t| (now - t) > WINDOW }
        times.empty?
      end
    end
  end
end

VELOCITY_TRACKER = VelocityTracker.new

# --- DEFCON Threat Level Monitor ---

class DefconMonitor
  property current_level : Int32 = 5
  property threat_count_last_min : Int32 = 0
  property last_threat_time : Time? = nil

  def initialize(@clock : Proc(Time) = -> { Time.utc })
    @buckets = Hash(Int64, Tuple(Int32, Int32)).new
    @mutex = Mutex.new
  end

  def record_threat(score : Int32) : Int32
    now = @clock.call
    @mutex.synchronize do
      second = now.to_unix
      count, maximum = @buckets[second]? || {0, 0}
      @buckets[second] = {count + 1, Math.max(maximum, score)}
      @last_threat_time = now
      recalculate(now)
      @current_level
    end
  end

  def tick : Int32
    @mutex.synchronize do
      recalculate(@clock.call)
      @current_level
    end
  end

  private def recalculate(now : Time)
    @buckets.reject! { |second, _| now.to_unix - second >= 60 }
    @threat_count_last_min = @buckets.values.sum { |bucket| bucket[0] }
    score = @buckets.values.max_of? { |bucket| bucket[1] } || 0
    @current_level = if score >= 90 || @threat_count_last_min >= 25
                       1
                     elsif score >= 70 || @threat_count_last_min >= 10
                       2
                     elsif @threat_count_last_min >= 4
                       3
                     elsif @threat_count_last_min >= 1
                       4
                     else
                       5
                     end
  end
end

DEFCON_MONITOR = DefconMonitor.new

# --- In-Memory IP Profile Intelligence ---

class IpProfileManager
  class InternalData
    property ip : String
    property total_requests : Int32 = 0
    property total_errors : Int32 = 0
    property threat_count : Int32 = 0
    property max_threat_score : Int32 = 0
    property recent_paths : Array(String) = Array(String).new
    property user_agents : Set(String) = Set(String).new
    property threat_tags : Set(String) = Set(String).new
    property first_seen : Time = Time.utc
    property last_seen : Time = Time.utc

    def initialize(@ip : String)
    end
  end

  def initialize(@capacity = 1024)
    @evictions = 0
    @profiles = Hash(String, InternalData).new
    @mutex = Mutex.new
  end

  def record(ip : String, path : String, status : Int32, user_agent : String, threat : ThreatEvaluation, at : Time = Time.utc)
    @mutex.synchronize do
      data = @profiles.delete(ip) || begin
        if @profiles.size >= @capacity
          @profiles.delete(@profiles.keys.first)
          @evictions += 1
        end
        d = InternalData.new(ip)
        d.first_seen = at
        d.last_seen = at
        @profiles[ip] = d
        d
      end

      @profiles[ip] = data
      data.total_requests += 1
      data.first_seen = at if at < data.first_seen
      data.last_seen = at if at > data.last_seen
      if status >= 400
        data.total_errors += 1
      end

      if threat.is_threat
        data.threat_count += 1
        if threat.score > data.max_threat_score
          data.max_threat_score = threat.score
        end
        if tag = threat.tag
          data.threat_tags.add(tag)
        end
      end

      data.user_agents.add(user_agent[0, 256]) if data.user_agents.size < 16 && !user_agent.empty? && user_agent != "-"

      data.recent_paths.unshift(path[0, 512])
      if data.recent_paths.size > 10
        data.recent_paths.pop
      end
    end
  end

  def get_profile(ip : String) : IpProfile?
    @mutex.synchronize do
      if data = @profiles[ip]?
        IpProfile.new(
          ip: data.ip,
          total_requests: data.total_requests,
          total_errors: data.total_errors,
          threat_count: data.threat_count,
          max_threat_score: data.max_threat_score,
          recent_paths: data.recent_paths.dup,
          user_agents: data.user_agents.to_a,
          first_seen: data.first_seen.to_s("%Y-%m-%d %H:%M:%S UTC"),
          last_seen: data.last_seen.to_s("%Y-%m-%d %H:%M:%S UTC"),
          threat_tags: data.threat_tags.to_a
        )
      else
        nil
      end
    end
  end

  def all_attackers(limit = 50) : Array(IpProfile)
    @mutex.synchronize do
      @profiles.values
        .select { |d| d.threat_count > 0 }
        .sort_by { |d| -d.threat_count }
        .first(limit)
        .map do |d|
          IpProfile.new(
            ip: d.ip,
            total_requests: d.total_requests,
            total_errors: d.total_errors,
            threat_count: d.threat_count,
            max_threat_score: d.max_threat_score,
            recent_paths: d.recent_paths.dup,
            user_agents: d.user_agents.to_a,
            first_seen: d.first_seen.to_s("%Y-%m-%d %H:%M:%S UTC"),
            last_seen: d.last_seen.to_s("%Y-%m-%d %H:%M:%S UTC"),
            threat_tags: d.threat_tags.to_a
          )
        end
    end
  end

  def stats
    @mutex.synchronize do
      total_ips = @profiles.size
      attacking_ips = @profiles.values.count { |d| d.threat_count > 0 }
      {total_ips: total_ips, attacking_ips: attacking_ips, evicted_profiles: @evictions, profile_capacity: @capacity}
    end
  end
end

IP_PROFILE_MANAGER = IpProfileManager.new

# --- Log Parser Module ---

module LogParser
  ACCESS_REGEX = /^(\S+) \S+ \S+ \[([^\]]+)\] "(?:([A-Z]+) (\S+)(?: [^"]*)?|([^"]*))" (\d+) (\d+) "(.*?)" "(.*?)"$/
  ERROR_REGEX  = /^(\d{4}\/\d{2}\/\d{2} \d{2}:\d{2}:\d{2}) \[(\w+)\] (?:\d+#\d+: \*\d+ )?(.*)$/
  CLIENT_REGEX = /client:\s*([0-9a-fA-F:.]+)/
  SERVER_REGEX = /server:\s*([a-zA-Z0-9.-]+)/

  BOT_PATTERNS = [
    "bot", "crawler", "spider", "slurp", "googlebot", "bingbot", "yandex",
    "duckduckgo", "baidu", "semrush", "ahrefs", "curl", "wget", "python",
    "nmap", "sqlmap", "nikto", "masscan", "censys", "zgrab", "nuclei",
    "ffuf", "gobuster", "dirsearch", "feroxbuster", "wpscan", "go-http-client",
    "okhttp", "claudebot", "claude-searchbot", "gptbot", "oai-searchbot",
    "perplexitybot", "bytespider", "ccbot",
  ]

  def self.parse_access(line : String, live : Bool = true) : AccessEvent?
    return nil if line.bytesize > 16_384 || !line.valid_encoding?
    if m = ACCESS_REGEX.match(line)
      method = m[3]? || "GET"
      path = m[4]? || (m[5]?.presence || "/")
      status = m[6].to_i? || 200
      bytes = m[7].to_i64? || 0_i64
      referer = m[8]
      ua = m[9]

      ua_lower = ua.downcase
      is_bot = BOT_PATTERNS.any? { |p| ua_lower.includes?(p) }

      return nil unless Socket::IPAddress.valid?(m[1]) && (100..599).includes?(status)
      is_burst = live ? VELOCITY_TRACKER.record(m[1])[0] : false
      threat = ThreatEngine.evaluate(path, ua, is_burst, referer)

      path = TelemetryPrivacy.url(path)
      referer = TelemetryPrivacy.url(referer)
      ua = TelemetryPrivacy.error(ua)[0, 512]
      IP_PROFILE_MANAGER.record(m[1], path, status, ua, threat, event_time(m[2]))

      AccessEvent.new(
        ip: m[1],
        time: m[2],
        method: method,
        path: path,
        status: status,
        bytes: bytes,
        referer: referer,
        user_agent: ua,
        is_bot: is_bot,
        threat_score: threat.score,
        threat_tag: threat.tag,
        threat_reason: threat.reason
      )
    else
      nil
    end
  end

  # Seeded history keeps its real timestamps; future skew is clamped to now.
  def self.event_time(value : String) : Time
    now = Time.utc
    parsed = Time.parse(value, "%d/%b/%Y:%H:%M:%S %z", Time::Location::UTC) rescue now
    parsed > now ? now : parsed
  end

  def self.parse_error(line : String) : ErrorEvent
    if m = ERROR_REGEX.match(line)
      time_str = m[1]
      level = m[2]
      detail = TelemetryPrivacy.error(m[3])
      client = CLIENT_REGEX.match(detail).try &.[1]?
      server = SERVER_REGEX.match(detail).try &.[1]?
      ErrorEvent.new(time: time_str, level: level, message: detail, client: client, server: server)
    else
      ErrorEvent.new(time: Time.utc.to_s("%Y/%m/%d %H:%M:%S"), level: "error", message: TelemetryPrivacy.error(line))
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

ACCESS_BUFFER = RingBuffer(AccessEvent).new(1000)
THREAT_BUFFER = RingBuffer(ThreatEvent).new(200)
ERROR_BUFFER  = RingBuffer(ErrorEvent).new(100)

# --- Rate Limiter for Login Protection ---

class RateLimiter
  record Attempt, count : Int32, first_attempt : Time, blocked_until : Time?

  MAX_ATTEMPTS     = 5
  WINDOW           = 10.minutes
  LOCKOUT_DURATION = 5.minutes

  def initialize(@max_attempts = MAX_ATTEMPTS, @window = WINDOW, @lockout = LOCKOUT_DURATION)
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
            @attempts[ip] = Attempt.new(count: 0, first_attempt: now, blocked_until: nil)
            return {false, 0}
          end
        elsif (now - att.first_attempt) > @window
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
      if !@attempts.has_key?(ip) && @attempts.size >= 4096
        prune_locked(now)
        # A full table must not lock out every new client: the aggregate
        # login budget still bounds total password-hashing work.
        return if @attempts.size >= 4096
      end
      att = @attempts[ip]?
      if att.nil? || ((now - att.first_attempt) > @window)
        @attempts[ip] = Attempt.new(count: 1, first_attempt: now, blocked_until: nil)
      else
        new_count = att.count + 1
        blocked = new_count >= @max_attempts ? (now + @lockout) : nil
        @attempts[ip] = Attempt.new(count: new_count, first_attempt: att.first_attempt, blocked_until: blocked)
      end
    end
  end

  def record_success(ip : String)
    @mutex.synchronize { @attempts.delete(ip) }
  end

  def prune
    now = Time.utc
    @mutex.synchronize { prune_locked(now) }
  end

  def size : Int32
    @mutex.synchronize { @attempts.size }
  end

  private def prune_locked(now : Time)
    @attempts.reject! do |_, att|
      if blocked = att.blocked_until
        now >= blocked
      else
        (now - att.first_attempt) > @window
      end
    end
  end
end

RATE_LIMITER = RateLimiter.new
LOGIN_BUDGET = RateLimiter.new(max_attempts: 30, window: 1.minute, lockout: 1.minute)

# --- Session Manager with TTL ---

class SessionManager
  record Session, id : String, token : String, username : String, created_at : Time, ip : String, user_agent : String, last_seen : Time

  SESSION_TTL = 24.hours

  def initialize(@ttl = SESSION_TTL, @idle_ttl = 1.hour, @clock : Proc(Time) = -> { Time.utc })
    @sessions = Hash(String, Session).new
    @mutex = Mutex.new
  end

  def create(username : String, ip : String, user_agent : String) : String
    token = Random::Secure.hex(32)
    id = Random::Secure.hex(8)
    now = @clock.call
    session = Session.new(
      id: id,
      token: token,
      username: username,
      created_at: now,
      ip: ip,
      user_agent: user_agent,
      last_seen: now
    )
    @mutex.synchronize do
      @sessions.delete(@sessions.keys.first) if @sessions.size >= 128
      @sessions[token] = session
    end
    token
  end

  def valid?(token : String?, touch : Bool = true) : Bool
    return false if token.nil? || token.empty?
    now = @clock.call
    @mutex.synchronize do
      if session = @sessions[token]?
        if (now - session.created_at) > @ttl || (now - session.last_seen) > @idle_ttl
          @sessions.delete(token)
          false
        else
          @sessions[token] = Session.new(
            id: session.id,
            token: session.token,
            username: session.username,
            created_at: session.created_at,
            ip: session.ip,
            user_agent: session.user_agent,
            last_seen: touch ? now : session.last_seen
          )
          true
        end
      else
        false
      end
    end
  end

  def current_id(token : String?) : String?
    return nil if token.nil? || token.empty?
    @mutex.synchronize { @sessions[token]?.try(&.id) }
  end

  def list(current_token : String?)
    now = @clock.call
    @mutex.synchronize do
      prune_locked(now)
      @sessions.values.sort_by { |s| -s.last_seen.to_unix }.map do |sess|
        {
          id:         sess.id,
          username:   sess.username,
          ip:         sess.ip,
          user_agent: sess.user_agent,
          created_at: sess.created_at.to_rfc3339,
          last_seen:  sess.last_seen.to_rfc3339,
          current:    !current_token.nil? && Crypto::Subtle.constant_time_compare(sess.token, current_token),
        }
      end
    end
  end

  def revoke_by_id(id : String) : Bool
    @mutex.synchronize do
      token = @sessions.find { |_, sess| sess.id == id }.try(&.[0])
      return false unless token
      @sessions.delete(token)
      true
    end
  end

  def revoke_others(current_token : String?) : Int32
    @mutex.synchronize do
      before = @sessions.size
      @sessions.reject! { |token, _| current_token.nil? || !Crypto::Subtle.constant_time_compare(token, current_token) }
      before - @sessions.size
    end
  end

  def revoke_all : Int32
    @mutex.synchronize do
      count = @sessions.size
      @sessions.clear
      count
    end
  end

  def destroy(token : String?)
    return if token.nil?
    @mutex.synchronize { @sessions.delete(token) }
  end

  def prune_expired
    @mutex.synchronize { prune_locked(@clock.call) }
  end

  private def prune_locked(now : Time)
    @sessions.reject! { |_, sess| (now - sess.created_at) > @ttl || (now - sess.last_seen) > @idle_ttl }
  end
end

SESSION_MANAGER = SessionManager.new
TOTP_VERIFIER   = Totp::Verifier.new
MFA_CHALLENGES  = MfaChallengeManager.new
AUTH_AUDIT      = AuthAuditLog.new(AppPaths.state_dir)
TRENDS_STORE    = TrendsStore.new(AppPaths.state_dir)

# --- WebSocket Hub with Dead Socket Cleanup & Heartbeat ---

class WebSocketHub
  record Client, socket : HTTP::WebSocket, queue : Channel(String), session_id : String?

  def initialize
    @clients = Hash(HTTP::WebSocket, Client).new
    @mutex = Mutex.new
  end

  def add(socket : HTTP::WebSocket, initial : String, session_id : String? = nil)
    queue = Channel(String).new(32)
    queue.send(initial)
    @mutex.synchronize { @clients[socket] = Client.new(socket, queue, session_id) }
    spawn do
      begin
        while message = queue.receive?
          socket.send(message)
        end
      rescue
      ensure
        remove(socket)
      end
    end
  end

  def disconnect_session(session_id : String)
    targets = @mutex.synchronize { @clients.values.select { |c| c.session_id == session_id } }
    targets.each do |client|
      client.socket.close(4001, "Session revoked") rescue nil
      remove(client.socket)
    end
  end

  def disconnect_except(session_id : String?)
    targets = @mutex.synchronize { @clients.values.reject { |c| !session_id.nil? && c.session_id == session_id } }
    targets.each do |client|
      client.socket.close(4001, "Session revoked") rescue nil
      remove(client.socket)
    end
  end

  def disconnect_all
    targets = @mutex.synchronize { @clients.values.dup }
    targets.each do |client|
      client.socket.close(4001, "Session revoked") rescue nil
      remove(client.socket)
    end
  end

  def remove(socket : HTTP::WebSocket)
    client = @mutex.synchronize { @clients.delete(socket) }
    client.try &.queue.close
    if socket.is_a?(BoundedWebSocket)
      socket.disconnect
    else
      socket.close rescue nil
    end
  end

  def broadcast(message : String)
    clients = @mutex.synchronize { @clients.values.dup }
    clients.each do |client|
      select
      when client.queue.send(message)
      else
        remove(client.socket)
      end
    rescue Channel::ClosedError
      remove(client.socket)
    end
  end

  def size : Int32
    @mutex.synchronize { @clients.size }
  end
end

WS_HUB = WebSocketHub.new

# Crystal 1.18's WebSocket accumulates fragmented messages in IO::Memory.
# Keep the standard protocol parser, but cap that buffer before assembly.
class SocketMessageBuffer < IO::Memory
  def write(slice : Bytes) : Nil
    raise IO::Error.new("WebSocket input limit exceeded") if size + slice.size > 4096
    super
  end
end

class BoundedWebSocket < HTTP::WebSocket
  def initialize(@transport : IO)
    super(@transport, sync_close: false)
    @current_message = SocketMessageBuffer.new
  end

  def disconnect
    @closed = true
    @transport.close rescue nil
  end
end

class LiveHandler < HTTP::WebSocketHandler
  def initialize
    super { |_, _| }
  end

  def call(context) : Nil
    request = context.request
    unless websocket_upgrade_request?(request) && request.headers["Sec-WebSocket-Version"]? == "13"
      context.response.headers["Connection"] = "close"
      context.response.headers["Sec-WebSocket-Version"] = "13"
      context.response.status_code = 426
      return
    end
    key = request.headers["Sec-WebSocket-Key"]?
    unless key && key.bytesize == 24
      context.response.headers["Connection"] = "close"
      context.response.status_code = 400
      return
    end
    response = context.response
    response.status_code = 101
    response.headers["Upgrade"] = "websocket"
    response.headers["Connection"] = "Upgrade"
    response.headers["Sec-WebSocket-Accept"] = HTTP::WebSocket::Protocol.key_challenge(key)
    response.upgrade do |io|
      if io.is_a?(TCPSocket)
        io.read_timeout = 75.seconds
        io.write_timeout = 5.seconds
      end
      socket = BoundedWebSocket.new(io)
      begin
        stream_socket(socket, context)
        socket.run
      rescue IO::Error
      ensure
        WS_HUB.remove(socket)
        io.close rescue nil
      end
    end
  end
end

LIVE_HANDLER    = LiveHandler.new
ACCESS_LOG_PATH = ENV["ACCESS_LOG_PATH"]? || "/var/log/nginx/access.log"
ERROR_LOG_PATH  = ENV["ERROR_LOG_PATH"]? || "/var/log/nginx/error.log"
APP_STARTED     = Time.monotonic

# --- Helper Methods ---

def app_log(msg : String)
  puts "[#{Time.local}] #{msg}"
end

def client_ip(env : HTTP::Server::Context) : String
  SecurityPolicy.client_ip(env.request)
end

LOGIN_MESSAGE_SLOT = %{<div class="error-msg" id="error-msg" role="alert"></div>}

def login_page(message : String? = nil) : String
  html = File.read("./src/login.html")
  return html unless message
  html.sub(LOGIN_MESSAGE_SLOT, %{<div class="error-msg visible" id="error-msg" role="alert">#{HTML.escape(message)}</div>})
end

def mfa_page(message : String? = nil) : String
  html = File.read("./src/mfa.html")
  return html unless message
  html.sub(LOGIN_MESSAGE_SLOT, %{<div class="error-msg visible" id="error-msg" role="alert">#{HTML.escape(message)}</div>})
end

def issue_session(env : HTTP::Server::Context, username : String, ip : String, user_agent : String)
  if old_token = env.request.cookies[SecurityPolicy::COOKIE]?.try(&.value)
    if old_id = SESSION_MANAGER.current_id(old_token)
      WS_HUB.disconnect_session(old_id)
    end
    SESSION_MANAGER.destroy(old_token)
  end
  token = SESSION_MANAGER.create(username, ip, user_agent)
  env.response.cookies << HTTP::Cookie.new(SecurityPolicy::COOKIE, token, path: "/", http_only: true, secure: true, extension: "SameSite=Strict")
end

def clear_cookie(env : HTTP::Server::Context, name : String)
  env.response.cookies << HTTP::Cookie.new(name, "", path: "/", http_only: true, secure: true, extension: "SameSite=Strict", expires: Time.utc(1970, 1, 1))
end

# --- Concurrency Pipeline: CSP Channels in Crystal ---

LOG_CHANNEL = Channel(Tuple(String, Bool)).new(512)

def start_worker_pool(num_workers = 3)
  num_workers.times do |worker_id|
    spawn do
      loop do
        begin
          line, is_error = LOG_CHANNEL.receive
          trimmed = line.strip
          next if trimmed.empty?

          if is_error
            error_event = LogParser.parse_error(trimmed)
            ERROR_BUFFER.push(error_event)
            WS_HUB.broadcast(error_event.to_json)
          else
            if access_event = LogParser.parse_access(trimmed)
              PipelineHealth.record(true)
              TRENDS_STORE.record(LogParser.event_time(access_event.time), access_event.status, access_event.bytes, access_event.is_bot, access_event.threat_score > 0)
              ACCESS_BUFFER.push(access_event)
              WS_HUB.broadcast(access_event.to_json)

              # If threat detected, register threat event and update DEFCON
              if access_event.threat_score > 0
                new_defcon = DEFCON_MONITOR.record_threat(access_event.threat_score)
                threat_event = ThreatEvent.new(
                  ip: access_event.ip,
                  time: access_event.time,
                  method: access_event.method,
                  path: access_event.path,
                  status: access_event.status,
                  score: access_event.threat_score,
                  tag: access_event.threat_tag || "Unknown Threat",
                  reason: access_event.threat_reason || "Heuristic trigger",
                  user_agent: access_event.user_agent
                )
                THREAT_BUFFER.push(threat_event)
                WS_HUB.broadcast(threat_event.to_json)
              end
            else
              PipelineHealth.record(false)
            end
          end
        rescue ex
          app_log "Worker error: #{ex.message}"
        end
      end
    end
  end
end

# --- Pre-seed Buffers from Log Files ---

def preseed_buffers
  access_path = ACCESS_LOG_PATH
  if File.exists?(access_path)
    begin
      lines = IO::Memory.new
      Process.run("tail", ["-n", "250", "--", access_path], output: lines)
      lines = lines.to_s.lines
      lines.each do |line|
        if event = LogParser.parse_access(line, live: false)
          ACCESS_BUFFER.push(event)
          if event.threat_score > 0
            THREAT_BUFFER.push(ThreatEvent.new(
              ip: event.ip,
              time: event.time,
              method: event.method,
              path: event.path,
              status: event.status,
              score: event.threat_score,
              tag: event.threat_tag || "Threat",
              reason: event.threat_reason || "Pre-seeded",
              user_agent: event.user_agent
            ))
          end
        end
      end
      app_log "Pre-seeded #{ACCESS_BUFFER.size} access events (#{THREAT_BUFFER.size} threats detected)."
    rescue ex
      app_log "Notice: Could not pre-seed access logs: #{ex.message}"
    end
  end

  error_path = ERROR_LOG_PATH
  if File.exists?(error_path)
    begin
      lines = IO::Memory.new
      Process.run("tail", ["-n", "30", "--", error_path], output: lines)
      lines = lines.to_s.lines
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
        while line = io.gets(16_385, chomp: false)
          if line.bytesize > 16_384
            until line.ends_with?('\n')
              remainder = io.gets(16_385, chomp: false)
              break unless remainder
              line = remainder
            end
            PipelineHealth.record(false)
            next
          end
          LOG_CHANNEL.send({line, is_error})
        end
      end
    rescue ex
      app_log "Tail process exited for #{file_path}: #{ex.message}. Restarting in 2s..."
    end
    sleep 2.seconds
  end
end

# --- Background Maintenance Tasks ---

unless ENV["CRYSTAL_ENV"]? == "test"
  spawn do
    loop do
      sleep 10.seconds
      # Regular DEFCON tick & Heartbeat to keep Cloudflare tunnels and browser sockets active
      current_defcon = DEFCON_MONITOR.tick
      payload = {
        type:             "heartbeat",
        timestamp:        Time.utc.to_unix,
        viewers:          WS_HUB.size,
        defcon:           current_defcon,
        threats_last_min: DEFCON_MONITOR.threat_count_last_min,
      }.to_json
      WS_HUB.broadcast(payload)
    end
  end

  spawn do
    loop do
      sleep 1.minute
      SESSION_MANAGER.prune_expired
      MFA_CHALLENGES.prune
      RATE_LIMITER.prune
      VELOCITY_TRACKER.prune
      TRENDS_STORE.save_if_dirty
    end
  end
end

# --- Kemal Configuration ---

Kemal.config.env = "production"
Kemal.config.public_folder = "./public"
Kemal.config.host_binding = "127.0.0.1"

Kemal.config.websocket_allowed_origins = [SecurityPolicy::ORIGIN]

# Enforce policy before static files, route matching and upgrades.
Kemal.config.add_handler(SecurityHandler.new, 0)
Kemal.config.powered_by_header = false
Kemal.config.max_request_body_size = 4096
Kemal.config.max_multipart_form_field_size = 4096

# --- HTTP Routes ---

get "/robots.txt" do |env|
  env.response.content_type = "text/plain; charset=utf-8"
  env.response.headers["X-Robots-Tag"] = "index, follow"
  env.response.headers["Cache-Control"] = "public, max-age=300, no-transform"
  "User-agent: *\nAllow: /\nAllow: /demo\nDisallow: /api/\nDisallow: /live\nDisallow: /login\nDisallow: /login/mfa\nSitemap: #{SecurityPolicy::ORIGIN}/sitemap.xml\n"
end

get "/sitemap.xml" do |env|
  env.response.content_type = "application/xml; charset=utf-8"
  env.response.headers["X-Robots-Tag"] = "index, follow"
  env.response.headers["Cache-Control"] = "public, max-age=300, no-transform"
  <<-XML
  <?xml version="1.0" encoding="UTF-8"?>
  <urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
    <url><loc>#{SecurityPolicy::ORIGIN}/</loc><changefreq>weekly</changefreq><priority>1.0</priority></url>
    <url><loc>#{SecurityPolicy::ORIGIN}/demo</loc><changefreq>weekly</changefreq><priority>0.9</priority></url>
  </urlset>
  XML
end

get "/demo" do |env|
  env.response.content_type = "text/html; charset=utf-8"
  env.response.headers["X-Robots-Tag"] = "index, follow"
  env.response.headers["Cache-Control"] = "public, max-age=300, no-transform"
  File.read("./src/demo.html").gsub("{{ORIGIN}}", SecurityPolicy::ORIGIN)
end

get "/health" do |env|
  env.response.content_type = "application/json"
  {status: "ok"}.to_json
end

get "/login" do |env|
  cookie = env.request.cookies[SecurityPolicy::COOKIE]?
  if cookie && SESSION_MANAGER.valid?(cookie.value)
    env.redirect "/"
    next ""
  end

  env.response.content_type = "text/html; charset=utf-8"
  login_page
end

post "/login" do |env|
  ip = client_ip(env)
  throttle = SecurityPolicy.throttle_key(ip)
  blocked, remaining = RATE_LIMITER.check(throttle)

  if blocked
    app_log "Login blocked for #{throttle} (cooldown remaining: #{remaining}s)"
    AUTH_AUDIT.record("auth_blocked", ip, "throttle=#{throttle} retry=#{remaining}s")
    env.response.status_code = 429
    env.response.headers["Retry-After"] = remaining.to_s
    env.response.content_type = "text/html; charset=utf-8"
    next login_page("Too many failed attempts. Try again in #{remaining} seconds.")
  end

  global_blocked, global_retry = LOGIN_BUDGET.check("login")
  if global_blocked
    AUTH_AUDIT.record("auth_blocked", ip, "global_budget retry=#{global_retry}s")
    env.response.status_code = 429
    env.response.headers["Retry-After"] = global_retry.to_s
    env.response.content_type = "text/html; charset=utf-8"
    next login_page("Sign-in is temporarily rate limited. Try again in #{global_retry} seconds.")
  end
  LOGIN_BUDGET.record_failure("login")
  username = env.params.body["username"]?
  password = env.params.body["password"]?
  user_agent = (env.request.headers["User-Agent"]? || "Unknown")[0, 512]

  admin_user = ENV["ADMIN_USER"]?
  admin_hash = ENV["ADMIN_PASS_HASH"]?
  authenticated = false

  if admin_user && admin_hash && (pw = password) && pw.bytesize <= 72 && pw.bytesize > 0
    begin
      # bcrypt always runs, so response time does not reveal the username.
      valid_password = Crypto::Bcrypt::Password.new(admin_hash).verify(pw)
      valid_user = Crypto::Subtle.constant_time_compare(username.to_s, admin_user)
      authenticated = valid_password && valid_user
    rescue
      authenticated = false
    end
  end

  if authenticated
    RATE_LIMITER.record_success(throttle)
    if Totp.enabled?
      challenge = MFA_CHALLENGES.create(username.to_s, ip, user_agent)
      env.response.cookies << HTTP::Cookie.new(MfaChallengeManager::COOKIE, challenge, path: "/", http_only: true, secure: true, extension: "SameSite=Strict")
      AUTH_AUDIT.record("mfa_challenge", ip, "password accepted; awaiting TOTP")
      app_log "mfa_challenge ip=#{ip}"
      env.redirect "/login/mfa"
    else
      # Never keep a pre-login token alive alongside the new session.
      issue_session(env, username.to_s, ip, user_agent)
      AUTH_AUDIT.record("auth_success", ip, "password login")
      app_log "auth_success ip=#{ip}"
      env.redirect "/"
    end
  else
    RATE_LIMITER.record_failure(throttle)
    AUTH_AUDIT.record("auth_failure", ip, "invalid credentials")
    app_log "auth_failure ip=#{ip}"
    env.response.status_code = 401
    env.response.content_type = "text/html; charset=utf-8"
    login_page("Invalid username or password.")
  end
end

get "/login/mfa" do |env|
  token = env.request.cookies[MfaChallengeManager::COOKIE]?.try(&.value)
  unless Totp.enabled? && MFA_CHALLENGES.get(token)
    env.redirect "/login"
    next ""
  end
  env.response.content_type = "text/html; charset=utf-8"
  mfa_page
end

post "/login/mfa" do |env|
  ip = client_ip(env)
  throttle = SecurityPolicy.throttle_key(ip)
  blocked, remaining = RATE_LIMITER.check(throttle)
  if blocked
    AUTH_AUDIT.record("auth_blocked", ip, "mfa throttle retry=#{remaining}s")
    env.response.status_code = 429
    env.response.headers["Retry-After"] = remaining.to_s
    env.response.content_type = "text/html; charset=utf-8"
    next mfa_page("Too many failed attempts. Try again in #{remaining} seconds.")
  end

  secret = Totp.configured_secret
  token = env.request.cookies[MfaChallengeManager::COOKIE]?.try(&.value)
  challenge = secret ? MFA_CHALLENGES.get(token) : nil
  unless secret && challenge
    clear_cookie(env, MfaChallengeManager::COOKIE)
    env.redirect "/login"
    next ""
  end

  code = env.params.body["code"]?.to_s.strip
  if TOTP_VERIFIER.verify_and_consume(secret, code)
    MFA_CHALLENGES.consume(token)
    RATE_LIMITER.record_success(throttle)
    clear_cookie(env, MfaChallengeManager::COOKIE)
    issue_session(env, challenge.username, ip, challenge.user_agent)
    AUTH_AUDIT.record("mfa_success", ip, "totp login")
    app_log "mfa_success ip=#{ip}"
    env.redirect "/"
  else
    RATE_LIMITER.record_failure(throttle)
    left = MFA_CHALLENGES.record_failure(token)
    AUTH_AUDIT.record("mfa_failure", ip, left == 0 ? "challenge exhausted" : "invalid or replayed code")
    app_log "mfa_failure ip=#{ip}"
    env.response.status_code = 401
    env.response.content_type = "text/html; charset=utf-8"
    if left == 0
      clear_cookie(env, MfaChallengeManager::COOKIE)
      login_page("Too many invalid verification codes. Please sign in again.")
    else
      mfa_page("Invalid or already used verification code. #{left} attempts remaining.")
    end
  end
end

post "/logout" do |env|
  ip = client_ip(env)
  if cookie = env.request.cookies[SecurityPolicy::COOKIE]?
    if sid = SESSION_MANAGER.current_id(cookie.value)
      WS_HUB.disconnect_session(sid)
    end
    SESSION_MANAGER.destroy(cookie.value)
  end
  clear_cookie(env, SecurityPolicy::COOKIE)
  AUTH_AUDIT.record("logout", ip, "operator signed out")
  env.redirect "/login"
end

# --- Security Center APIs ---

get "/api/security" do |env|
  env.response.content_type = "application/json"
  token = env.request.cookies[SecurityPolicy::COOKIE]?.try(&.value)
  {
    mfa: {
      enabled:        Totp.enabled?,
      configured_via: Totp.enabled? ? "environment (ADMIN_TOTP_SECRET)" : "not configured",
      replay_guard:   TOTP_VERIFIER.used_any?,
    },
    session_policy: {
      ttl_hours:    24,
      idle_minutes: 60,
      cookie:       SecurityPolicy::COOKIE,
      max_viewers:  SecurityPolicy::MAX_VIEWERS,
    },
    active_sessions:  SESSION_MANAGER.list(token),
    audit_persistent: AUTH_AUDIT.persistent?,
    audit_events:     AUTH_AUDIT.recent(100),
  }.to_json
end

post "/api/sessions/revoke-others" do |env|
  env.response.content_type = "application/json"
  token = env.request.cookies[SecurityPolicy::COOKIE]?.try(&.value)
  current_id = SESSION_MANAGER.current_id(token)
  revoked = SESSION_MANAGER.revoke_others(token)
  WS_HUB.disconnect_except(current_id)
  AUTH_AUDIT.record("sessions_revoked_others", client_ip(env), "revoked=#{revoked}")
  {revoked: revoked}.to_json
end

post "/api/sessions/revoke-all" do |env|
  env.response.content_type = "application/json"
  revoked = SESSION_MANAGER.revoke_all
  WS_HUB.disconnect_all
  clear_cookie(env, SecurityPolicy::COOKIE)
  AUTH_AUDIT.record("sessions_revoked_all", client_ip(env), "revoked=#{revoked}")
  {revoked: revoked}.to_json
end

post "/api/sessions/:id/revoke" do |env|
  env.response.content_type = "application/json"
  target_id = env.params.url["id"]
  unless /\A[0-9a-f]{16}\z/.matches?(target_id)
    halt env, status_code: 400, response: ({error: "Invalid session identifier"}.to_json)
  end
  token = env.request.cookies[SecurityPolicy::COOKIE]?.try(&.value)
  is_self = SESSION_MANAGER.current_id(token) == target_id
  unless SESSION_MANAGER.revoke_by_id(target_id)
    halt env, status_code: 404, response: ({error: "Session not found"}.to_json)
  end
  WS_HUB.disconnect_session(target_id)
  clear_cookie(env, SecurityPolicy::COOKIE) if is_self
  AUTH_AUDIT.record("session_revoked", client_ip(env), "id=#{target_id} self=#{is_self}")
  {revoked: true, self: is_self}.to_json
end

post "/api/security/totp/preview" do |env|
  env.response.content_type = "application/json"
  secret = Totp.generate_secret(20)
  account = ENV["ADMIN_USER"]? || "operator"
  uri = Totp.otpauth_uri(secret, account)
  AUTH_AUDIT.record("totp_preview_generated", client_ip(env), "enrollment secret displayed (not activated)")
  {
    secret:   secret,
    uri:      uri,
    env_line: "ADMIN_TOTP_SECRET=#{secret}",
  }.to_json
end

# --- Deep Dive Intelligence APIs ---

get "/api/ip/:ip" do |env|
  env.response.content_type = "application/json"
  target_ip = env.params.url["ip"]
  unless Socket::IPAddress.valid?(target_ip)
    halt env, status_code: 400, response: ({error: "Invalid IP address"}.to_json)
  end
  if profile = IP_PROFILE_MANAGER.get_profile(target_ip)
    profile.to_json
  else
    env.response.status_code = 404
    {error: "IP not found in active telemetry buffer", ip: target_ip}.to_json
  end
end

get "/api/overview" do |env|
  env.response.content_type = "application/json"
  TelemetryOverview.snapshot.to_json
end

get "/api/trends" do |env|
  env.response.content_type = "application/json"
  range = env.params.query["range"]? || "24h"
  unless TrendsStore::VALID_RANGES.includes?(range)
    halt env, status_code: 400, response: ({error: "Invalid range; use 1h, 24h, 7d or 30d"}.to_json)
  end
  TRENDS_STORE.snapshot(range).to_json
end

get "/api/threats" do |env|
  env.response.content_type = "application/json"
  {
    defcon:              DEFCON_MONITOR.current_level,
    threats_last_minute: DEFCON_MONITOR.threat_count_last_min,
    threats:             THREAT_BUFFER.all,
    top_attackers:       IP_PROFILE_MANAGER.all_attackers(20),
  }.to_json
end

get "/api/rules" do |env|
  env.response.content_type = "application/json"
  counts = Hash(String, Int32).new(0)
  ACCESS_BUFFER.all.each do |event|
    if tag = event.threat_tag
      counts[tag] += 1
    end
  end
  rules = ThreatEngine.catalog.map do |rule|
    {
      id:            rule.id,
      tag:           rule.tag,
      score:         rule.score,
      severity:      rule.severity,
      category:      rule.category,
      description:   rule.description,
      matched_count: counts[rule.tag]? || 0,
    }
  end
  {rules: rules, retained_requests: ACCESS_BUFFER.size}.to_json
end

get "/api/report" do |env|
  env.response.content_type = "text/markdown; charset=utf-8"
  now_str = Time.utc.to_s("%Y-%m-%d %H:%M:%S UTC")
  stats = IP_PROFILE_MANAGER.stats
  threats = THREAT_BUFFER.all
  attackers = IP_PROFILE_MANAGER.all_attackers(10)

  String.build do |io|
    io.puts "# Crystal Traffic & Security Incident Report"
    io.puts "**Generated at:** `#{now_str}`"
    io.puts "**Host:** `#{TelemetryPrivacy.markdown(SecurityPolicy.public_host)}`"
    io.puts "**Current DEFCON Level:** `DEFCON #{DEFCON_MONITOR.current_level}`"
    io.puts ""
    io.puts "## 1. Executive Summary"
    io.puts "- **Requests retained in ring buffer:** `#{ACCESS_BUFFER.size}`"
    io.puts "- **Total Active Unique Client IPs:** `#{stats[:total_ips]}`"
    io.puts "- **IPs with heuristic matches:** `#{stats[:attacking_ips]}`"
    io.puts "- **Threats Detected:** `#{threats.size}`"
    io.puts "- **Server Error Events:** `#{ERROR_BUFFER.size}`"
    io.puts ""
    io.puts "This is passive heuristic telemetry. Matches do not prove an attack succeeded or traffic was blocked. Query values are redacted; path segments and IPs can still contain personal data."
    io.puts ""
    io.puts "## 2. IPs with heuristic matches"
    io.puts "| IP Address | Threat Count | Max Score | Identified Tags | Last Active |"
    io.puts "| :--- | :--- | :--- | :--- | :--- |"
    if attackers.empty?
      io.puts "| *No active threats logged* | - | - | - | - |"
    else
      attackers.each do |att|
        tags = att.threat_tags.empty? ? "Generic Probe" : att.threat_tags.join(", ")
        io.puts "| `#{att.ip}` | **#{att.threat_count}** | `#{att.max_threat_score}` | #{tags} | #{att.last_seen} |"
      end
    end
    io.puts ""
    io.puts "## 3. Recent Attack Signatures"
    threats.last(15).reverse.each do |t|
      io.puts "- `[#{TelemetryPrivacy.markdown(t.time)}]` **#{t.tag}** (Score: #{t.score}) from `#{t.ip}` via `#{t.method} #{TelemetryPrivacy.markdown(t.path)}`: *#{t.reason}*"
    end
    io.puts ""
    io.puts "---"
    io.puts "*Generated automatically by Crystal Traffic Analyzer Threat Intelligence Engine*"
  end
end

def stream_socket(socket : HTTP::WebSocket, env : HTTP::Server::Context)
  token = env.request.cookies[SecurityPolicy::COOKIE]?.try(&.value)
  spawn do
    until socket.closed?
      sleep 5.seconds
      unless SESSION_MANAGER.valid?(token, touch: false)
        socket.close(4001, "Session expired")
        WS_HUB.remove(socket)
        break
      end
    end
  end

  initial_payload = {
    type:             "init",
    access_history:   ACCESS_BUFFER.all,
    threat_history:   THREAT_BUFFER.all,
    error_history:    ERROR_BUFFER.all,
    viewers:          WS_HUB.size + 1,
    defcon:           DEFCON_MONITOR.current_level,
    threats_last_min: DEFCON_MONITOR.threat_count_last_min,
  }.to_json

  begin
    WS_HUB.add(socket, initial_payload, SESSION_MANAGER.current_id(token))
  rescue
    WS_HUB.remove(socket)
  end

  socket.on_message do |msg|
    socket.close(1008, "Unexpected message") unless msg == "pong" || msg == "ping"
  end

  socket.on_close do
    WS_HUB.remove(socket)
  end
end

get "/live" do |env|
  LIVE_HANDLER.call(env)
  ""
end

get "/" do |env|
  env.response.content_type = "text/html; charset=utf-8"
  cookie = env.request.cookies[SecurityPolicy::COOKIE]?
  if cookie && SESSION_MANAGER.valid?(cookie.value)
    File.read("./src/index.html")
  else
    env.response.headers["X-Robots-Tag"] = "index, follow"
    env.response.headers["Cache-Control"] = "public, max-age=300, no-transform"
    File.read("./src/landing.html").gsub("{{ORIGIN}}", SecurityPolicy::ORIGIN)
  end
end

get "/index.html" do |env|
  env.redirect "/"
end

# --- Port Allocation & Startup ---

unless ENV["CRYSTAL_ENV"]? == "test"
  if ARGV.includes?("--generate-totp")
    secret = Totp.generate_secret(20)
    account = ENV["ADMIN_USER"]? || "operator"
    puts "ADMIN_TOTP_SECRET=#{secret}"
    puts "otpauth_uri=#{Totp.otpauth_uri(secret, account)}"
    exit 0
  end
  SecurityPolicy.validate_configuration!
  Signal::TERM.trap do
    TRENDS_STORE.save_if_dirty
    exit 0
  end
  AUTH_AUDIT.record("server_started", "local", "mfa=#{Totp.enabled?} persistent=#{AUTH_AUDIT.persistent?}")
  preseed_buffers
  start_worker_pool(3)
  spawn tail_log(ACCESS_LOG_PATH, false)
  spawn tail_log(ERROR_LOG_PATH, true)

  port = ENV["PORT"]?.try(&.to_i?) || 8070
  raise "Invalid PORT" unless (1024..65535).includes?(port)
  app_log "Crystal Traffic Analyzer listening on http://127.0.0.1:#{port}"

  Kemal.config.port = port
  Kemal.run
end
