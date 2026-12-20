require "html"

module SecurityPolicy
  MAX_VIEWERS  = 8
  COOKIE       = "__Host-crystal"
  ORIGIN       = ENV["APP_ORIGIN"]? || "https://crystal.micutu.com"
  PUBLIC_PATHS = Set{"/", "/demo", "/login", "/login/mfa", "/health", "/robots.txt", "/sitemap.xml", "/og-image.svg", "/style.css", "/login.css", "/public.css", "/app.js", "/core.js", "/incidents.js", "/access.js", "/ux.js", "/demo.js", "/vendor/chart.umd.min.js", "/favicon.svg", "/favicon.ico", "/manifest.json"}

  def self.validate_configuration!
    username = ENV["ADMIN_USER"]?
    hash = ENV["ADMIN_PASS_HASH"]?
    raise "Configure ADMIN_USER and ADMIN_PASS_HASH before starting" unless username && !username.empty? && username.bytesize <= 128 && hash
    begin
      Crypto::Bcrypt::Password.new(hash)
    rescue
      raise "ADMIN_PASS_HASH must be a valid bcrypt hash"
    end
    if totp_secret = Totp.configured_secret
      Totp.validate_secret!(totp_secret)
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

  # A single IPv6 host usually controls a whole /64, so per-address throttling
  # would let it rotate addresses indefinitely. IPv4-mapped addresses collapse
  # to their IPv4 form so both notations share one bucket.
  def self.throttle_key(ip : String) : String
    if fields = Socket::IPAddress.parse_v6_fields?(ip)
      if (0..4).all? { |index| fields[index] == 0 } && fields[5] == 0xffff
        return "#{fields[6] >> 8}.#{fields[6] & 0xff}.#{fields[7] >> 8}.#{fields[7] & 0xff}"
      end
      return (0..3).map { |index| fields[index].to_s(16) }.join(':') + "::/64"
    end
    ip
  end

  def self.public_host : String
    URI.parse(ORIGIN).host || "localhost"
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

  CSP = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; font-src 'self'; connect-src 'self'; manifest-src 'self'; worker-src 'none'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"

  def call(context : HTTP::Server::Context)
    env = context
    headers = env.response.headers
    # The application is the single source of these headers; the dedicated
    # Nginx vhost only adds HSTS. no-transform stops Cloudflare script injection.
    headers["Cache-Control"] = "no-store, private, no-transform"
    headers["Pragma"] = "no-cache"
    headers["X-Content-Type-Options"] = "nosniff"
    headers["X-Frame-Options"] = "DENY"
    headers["Referrer-Policy"] = "same-origin"
    headers["X-Robots-Tag"] = "noindex, nofollow, noarchive"
    headers["Permissions-Policy"] = "accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=(), interest-cohort=()"
    headers["Cross-Origin-Opener-Policy"] = "same-origin"
    headers["Cross-Origin-Resource-Policy"] = "same-origin"
    headers["Origin-Agent-Cluster"] = "?1"
    headers["X-Permitted-Cross-Domain-Policies"] = "none"
    headers["Content-Security-Policy"] = CSP
    path = env.request.path
    unless path.starts_with?("/") && /\A[A-Z]+\z/.matches?(env.request.method)
      return reject(env, 400, "Malformed request")
    end
    if {"/login", "/login/mfa"}.includes?(path) && env.request.method == "POST"
      media_type = env.request.headers["Content-Type"]?.try(&.split(';', 2).first.downcase)
      return reject(env, 415, "Use a URL-encoded login form") unless media_type == "application/x-www-form-urlencoded"
    end
    if {"POST", "PUT", "PATCH", "DELETE"}.includes?(env.request.method) && !SecurityPolicy.allowed_origin?(env.request)
      return reject(env, 403, "Forbidden origin")
    end
    if path == "/live"
      return reject(env, 403, "Forbidden origin") unless SecurityPolicy.allowed_origin?(env.request)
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
    # Capacity is only disclosed to authenticated operators.
    if path == "/live" && WS_HUB.size >= SecurityPolicy::MAX_VIEWERS
      return reject(env, 503, "Viewer capacity reached")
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
