require "html"

module SecurityPolicy
  MAX_VIEWERS  = 8
  COOKIE       = "__Host-crystal"
  ORIGIN       = ENV["APP_ORIGIN"]? || "https://crystal.micutu.com"
  PUBLIC_PATHS = Set{"/login", "/health", "/robots.txt", "/style.css", "/login.css", "/app.js", "/core.js", "/incidents.js", "/workspace.js", "/vendor/chart.umd.min.js", "/favicon.svg", "/favicon.ico", "/manifest.json"}

  def self.validate_configuration!
    username = ENV["ADMIN_USER"]?
    hash = ENV["ADMIN_PASS_HASH"]?
    raise "Configure ADMIN_USER and ADMIN_PASS_HASH before starting" unless username && !username.empty? && username.bytesize <= 128 && hash
    begin
      Crypto::Bcrypt::Password.new(hash)
    rescue
      raise "ADMIN_PASS_HASH must be a valid bcrypt hash"
    end
    origin = URI.parse(ORIGIN)
    local = {"127.0.0.1", "localhost", "::1"}.includes?(origin.host)
    unless (origin.scheme == "https" || (origin.scheme == "http" && local)) && origin.host && origin.path.empty? && !origin.user && !origin.query && !origin.fragment
      raise "APP_ORIGIN must be an HTTPS origin, or HTTP on loopback for local testing"
    end
  end

  def self.client_ip(request : HTTP::Request) : String
    remote = request.remote_address
    peer = remote.is_a?(Socket::IPAddress) ? remote.address : "unknown"
    # The loopback Nginx proxy must overwrite X-Real-IP with $remote_addr.
    if peer == "127.0.0.1" || peer == "::1"
      if candidate = request.headers["X-Real-IP"]?
        return candidate if Socket::IPAddress.valid?(candidate)
      end
    end
    peer
  end

  def self.allowed_origin?(request : HTTP::Request) : Bool
    request.headers["Origin"]? == ORIGIN
  end
end

module TelemetryPrivacy
  # Evaluate signatures on raw paths, then redact before storing/broadcasting.
  def self.url(value : String) : String
    clean = value.gsub(/[\x00-\x1f\x7f]/, "")[0, 2048]
    clean = clean.gsub(/(https?:\/\/)[^\s\/@]+:[^\s\/@]+@/i, "\\1[redacted]@")
    clean = clean.split('#', 2).first
    pieces = clean.split('?', 2)
    return clean if pieces.size < 2
    keys = pieces[1].split('&').first(32).map do |pair|
      key = pair.split('=', 2).first
      "#{key[0, 80]}=[redacted]"
    end
    "#{pieces[0]}?#{keys.join('&')}"
  end

  def self.markdown(value : String) : String
    HTML.escape(value).gsub('`', "&#96;").gsub('|', "&#124;").gsub('\\', "&#92;").gsub(/[\r\n]/, " ")
  end

  def self.error(value : String) : String
    value.gsub(/(?:https?:\/\/|\/)[^\s"<>]+/) { |url| self.url(url) }
      .gsub(/\b(authorization|cookie|password|token|secret|api[_-]?key)\s*[:=]\s*[^\s,;]+/i, "\\1=[redacted]")
      .gsub(/[\x00-\x08\x0b-\x1f\x7f]/, "")[0, 2048]
  end
end

class SecurityHandler
  include HTTP::Handler

  def call(context : HTTP::Server::Context)
    env = context
    headers = env.response.headers
    headers["Cache-Control"] = "no-store, private"
    headers["Pragma"] = "no-cache"
    headers["X-Content-Type-Options"] = "nosniff"
    headers["X-Frame-Options"] = "DENY"
    headers["Referrer-Policy"] = "same-origin"
    headers["X-Robots-Tag"] = "noindex, nofollow, noarchive"
    headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
    path = env.request.path
    unless path.starts_with?("/") && /\A[A-Z]+\z/.matches?(env.request.method)
      return reject(env, 400, "Malformed request")
    end
    if path == "/login" && env.request.method == "POST"
      media_type = env.request.headers["Content-Type"]?.try(&.split(';', 2).first.downcase)
      return reject(env, 415, "Use a URL-encoded login form") unless media_type == "application/x-www-form-urlencoded"
    end
    if {"POST", "PUT", "PATCH", "DELETE"}.includes?(env.request.method) && !SecurityPolicy.allowed_origin?(env.request)
      return reject(env, 403, "Forbidden origin")
    end
    if path == "/live"
      return reject(env, 403, "Forbidden origin") unless SecurityPolicy.allowed_origin?(env.request)
      return reject(env, 503, "Viewer capacity reached") if WS_HUB.size >= SecurityPolicy::MAX_VIEWERS
    end
    unless SecurityPolicy::PUBLIC_PATHS.includes?(path)
      token = env.request.cookies[SecurityPolicy::COOKIE]?.try(&.value)
      unless SESSION_MANAGER.valid?(token)
        if path.starts_with?("/api/") || path == "/live"
          return reject(env, 401, "Unauthorized")
        end
        env.response.status_code = 302
        headers["Location"] = "/login"
        return
      end
    end
    call_next(env)
  end

  private def reject(env, code, message)
    env.response.headers["Connection"] = "close"
    env.response.status_code = code
    env.response.content_type = "application/json"
    env.response.print({error: message}.to_json)
  end
end
