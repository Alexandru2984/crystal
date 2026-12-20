require "crypto/subtle"
require "json"
require "openssl/hmac"
require "random/secure"
require "uri"

module AppPaths
  def self.state_dir : String?
    if configured = ENV["STATE_DIR"]?.presence
      return configured
    end
    return nil if ENV["CRYSTAL_ENV"]? == "test"
    default_dir = "/var/lib/traffic-analyzer"
    Dir.exists?(default_dir) ? default_dir : nil
  end
end

# RFC 4648 Base32 (no external dependency). Accepts optional padding and
# separators so authenticator secrets copied from terminal/apps parse cleanly.
module Base32
  ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

  def self.encode(bytes : Bytes) : String
    return "" if bytes.empty?
    String.build do |io|
      buffer = 0_u32
      bits = 0
      bytes.each do |byte|
        buffer = (buffer << 8) | byte
        bits += 8
        while bits >= 5
          bits -= 5
          io << ALPHABET[(buffer >> bits) & 0x1f]
        end
      end
      if bits > 0
        io << ALPHABET[(buffer << (5 - bits)) & 0x1f]
      end
    end
  end

  def self.decode?(input : String) : Bytes?
    cleaned = input.gsub(/[\s=-]+/, "").upcase
    return nil if cleaned.empty? || cleaned.bytesize > 128
    out = IO::Memory.new
    buffer = 0_u32
    bits = 0
    cleaned.each_byte do |byte|
      value = ALPHABET.byte_index(byte)
      return nil unless value
      buffer = (buffer << 5) | value.to_u32
      bits += 5
      if bits >= 8
        bits -= 8
        out.write_byte(((buffer >> bits) & 0xff).to_u8)
      end
    end
    out.to_slice
  end
end

# RFC 6238 TOTP (SHA-1, 6 digits, 30-second step, +/-1 step skew tolerance).
module Totp
  STEP_SECONDS = 30_i64
  DIGITS       =      6
  SKEW_STEPS   =  1_i64

  def self.configured_secret : String?
    ENV["ADMIN_TOTP_SECRET"]?.presence
  end

  def self.enabled? : Bool
    !configured_secret.nil?
  end

  def self.validate_secret!(secret_b32 : String) : Bytes
    bytes = Base32.decode?(secret_b32)
    raise "ADMIN_TOTP_SECRET must be valid Base32 (at least 16 characters / 80 bits)" unless bytes && bytes.size >= 10
    bytes
  end

  def self.generate_secret(num_bytes : Int32 = 20) : String
    Base32.encode(Random::Secure.random_bytes(num_bytes))
  end

  def self.code(secret : Bytes, counter : Int64) : String
    counter_bytes = Bytes.new(8)
    IO::ByteFormat::BigEndian.encode(counter, counter_bytes)
    digest = OpenSSL::HMAC.digest(OpenSSL::Algorithm::SHA1, secret, counter_bytes)
    offset = (digest[digest.size - 1] & 0x0f).to_i32
    binary = ((digest[offset].to_u32 & 0x7f) << 24) |
             ((digest[offset + 1].to_u32 & 0xff) << 16) |
             ((digest[offset + 2].to_u32 & 0xff) << 8) |
             (digest[offset + 3].to_u32 & 0xff)
    otp = binary % (10_u32 ** DIGITS)
    otp.to_s.rjust(DIGITS, '0')
  end

  def self.code_at(secret : Bytes, at : Time = Time.utc) : String
    code(secret, at.to_unix // STEP_SECONDS)
  end

  def self.match_step(secret : Bytes, candidate : String, at : Time = Time.utc, skew : Int64 = SKEW_STEPS) : Int64?
    return nil unless /\A\d{6}\z/.matches?(candidate)
    current = at.to_unix // STEP_SECONDS
    matched : Int64? = nil
    (-skew..skew).each do |delta|
      step = current + delta
      next if step < 0
      expected = code(secret, step)
      matched = step if Crypto::Subtle.constant_time_compare(expected, candidate)
    end
    matched
  end

  def self.otpauth_uri(secret_b32 : String, account : String, issuer : String = "Crystal Traffic") : String
    label = URI.encode_path_segment("#{issuer}:#{account}")
    params = URI::Params.encode({
      "secret"    => secret_b32,
      "issuer"    => issuer,
      "algorithm" => "SHA1",
      "digits"    => DIGITS.to_s,
      "period"    => STEP_SECONDS.to_s,
    })
    "otpauth://totp/#{label}?#{params}"
  end

  # Tracks the highest accepted TOTP time step to reject replayed codes.
  class Verifier
    def initialize(@clock : Proc(Time) = -> { Time.utc })
      @mutex = Mutex.new
      @last_used_step = -1_i64
    end

    def verify_and_consume(secret_b32 : String, candidate : String) : Bool
      secret = Base32.decode?(secret_b32)
      return false unless secret && secret.size >= 10
      step = Totp.match_step(secret, candidate.strip, @clock.call)
      return false unless step
      @mutex.synchronize do
        return false if step <= @last_used_step
        @last_used_step = step
        true
      end
    end

    def used_any? : Bool
      @mutex.synchronize { @last_used_step >= 0 }
    end
  end
end

# Short-lived pre-authentication challenge cookie issued after password success
# when TOTP is enabled. Never accepted as an operator session token.
class MfaChallengeManager
  COOKIE       = "__Host-crystal-mfa"
  MAX_ATTEMPTS =  5
  CAPACITY     = 64

  record Challenge, username : String, ip : String, user_agent : String, created_at : Time, failures : Int32

  def initialize(@ttl = 5.minutes, @clock : Proc(Time) = -> { Time.utc })
    @challenges = Hash(String, Challenge).new
    @mutex = Mutex.new
  end

  def create(username : String, ip : String, user_agent : String) : String
    token = Random::Secure.hex(32)
    now = @clock.call
    @mutex.synchronize do
      prune_locked(now)
      @challenges.delete(@challenges.keys.first) if @challenges.size >= CAPACITY
      @challenges[token] = Challenge.new(username, ip, user_agent, now, 0)
    end
    token
  end

  def get(token : String?) : Challenge?
    return nil if token.nil? || token.empty?
    now = @clock.call
    @mutex.synchronize do
      challenge = @challenges[token]?
      return nil unless challenge
      if (now - challenge.created_at) > @ttl || challenge.failures >= MAX_ATTEMPTS
        @challenges.delete(token)
        return nil
      end
      challenge
    end
  end

  # Returns remaining attempts (0 means the challenge was invalidated).
  def record_failure(token : String?) : Int32
    return 0 if token.nil? || token.empty?
    @mutex.synchronize do
      challenge = @challenges[token]?
      return 0 unless challenge
      failures = challenge.failures + 1
      if failures >= MAX_ATTEMPTS
        @challenges.delete(token)
        0
      else
        @challenges[token] = Challenge.new(challenge.username, challenge.ip, challenge.user_agent, challenge.created_at, failures)
        MAX_ATTEMPTS - failures
      end
    end
  end

  def consume(token : String?) : Challenge?
    return nil if token.nil? || token.empty?
    now = @clock.call
    @mutex.synchronize do
      challenge = @challenges.delete(token)
      return nil unless challenge
      return nil if (now - challenge.created_at) > @ttl || challenge.failures >= MAX_ATTEMPTS
      challenge
    end
  end

  def prune
    @mutex.synchronize { prune_locked(@clock.call) }
  end

  private def prune_locked(now : Time)
    @challenges.reject! { |_, c| (now - c.created_at) > @ttl || c.failures >= MAX_ATTEMPTS }
  end
end

# Bounded authentication and administrative audit log. Persists as mode-0600
# JSONL inside STATE_DIR when available, otherwise stays in memory.
class AuthAuditLog
  MEMORY_CAPACITY =     200
  DISK_MAX_LINES  =     600
  DISK_KEEP_LINES =     400
  DISK_MAX_BYTES  = 262_144

  struct Entry
    include JSON::Serializable

    property at : String
    property event : String
    property ip : String
    property detail : String

    def initialize(@at : String, @event : String, @ip : String, @detail : String)
    end
  end

  @path : String?
  @disk_lines : Int32 = 0

  def initialize(state_dir : String? = nil, @clock : Proc(Time) = -> { Time.utc })
    @mutex = Mutex.new
    @entries = Array(Entry).new
    @path = nil
    if dir = state_dir
      begin
        Dir.mkdir_p(dir, 0o700) unless Dir.exists?(dir)
        candidate = File.join(dir, "auth-audit.jsonl")
        @path = candidate
        load_existing(candidate)
      rescue ex
        @path = nil
        STDERR.puts "AuthAuditLog persistence disabled: #{ex.message}"
      end
    end
  end

  def persistent? : Bool
    @mutex.synchronize { !@path.nil? }
  end

  def record(event : String, ip : String, detail : String = "")
    safe_event = sanitize(event, 48)
    safe_ip = sanitize(ip, 64)
    safe_detail = sanitize(detail, 240)
    entry = Entry.new(@clock.call.to_rfc3339, safe_event, safe_ip, safe_detail)
    @mutex.synchronize do
      @entries << entry
      while @entries.size > MEMORY_CAPACITY
        @entries.shift
      end
      append_locked(entry)
    end
  end

  def recent(limit : Int32 = 100) : Array(Entry)
    bounded = Math.min(MEMORY_CAPACITY, Math.max(1, limit))
    @mutex.synchronize { @entries.reverse.first(bounded) }
  end

  private def sanitize(value : String, max_len : Int32) : String
    value.gsub(/[\x00-\x1f\x7f]/, " ").strip[0, max_len]
  end

  private def load_existing(path : String)
    return unless File.exists?(path)
    lines = File.read_lines(path).last(DISK_MAX_LINES)
    @disk_lines = lines.size
    lines.last(MEMORY_CAPACITY).each do |line|
      next if line.strip.empty?
      entry = Entry.from_json(line) rescue nil
      @entries << entry if entry
    end
  rescue
    @disk_lines = 0
  end

  private def append_locked(entry : Entry)
    path = @path
    return unless path
    line = entry.to_json + "\n"
    File.open(path, "a", 0o600) do |file|
      file << line
      file.flush
    end
    File.chmod(path, 0o600) rescue nil
    @disk_lines += 1
    info = File.info?(path)
    if @disk_lines > DISK_MAX_LINES || (info && info.size > DISK_MAX_BYTES)
      compact_locked(path)
    end
  rescue ex
    STDERR.puts "AuthAuditLog write failed: #{ex.message}"
  end

  private def compact_locked(path : String)
    lines = File.read_lines(path).last(DISK_KEEP_LINES)
    tmp = "#{path}.tmp-#{Process.pid}"
    File.open(tmp, "w", 0o600) do |file|
      lines.each { |line| file.puts(line) }
      file.flush
    end
    File.chmod(tmp, 0o600) rescue nil
    File.rename(tmp, path)
    @disk_lines = lines.size
  rescue
    File.delete(tmp) rescue nil if tmp
  end
end
