require "json"

# Privacy-preserving aggregate traffic trends stored inside STATE_DIR.
# Retains only integer counters per time bucket: zero IPs, paths, user agents,
# query keys, referrers, or personal data are ever written to disk.
class TrendsStore
  MINUTE_SECONDS =    60_i64
  HOUR_SECONDS   =  3600_i64
  DAY_SECONDS    = 86400_i64
  MAX_MINUTES    =      1440 # 24 hours
  MAX_HOURS      =       720 # 30 days
  VALID_RANGES   = Set{"1h", "24h", "7d", "30d"}

  struct Bucket
    include JSON::Serializable

    property t : Int64
    property requests : Int64 = 0_i64
    property bytes : Int64 = 0_i64
    property s2xx : Int64 = 0_i64
    property s3xx : Int64 = 0_i64
    property s4xx : Int64 = 0_i64
    property s5xx : Int64 = 0_i64
    property bots : Int64 = 0_i64
    property threats : Int64 = 0_i64

    def initialize(@t : Int64)
    end

    def add(status : Int32, req_bytes : Int64, is_bot : Bool, is_threat : Bool)
      @requests += 1
      @bytes += req_bytes if req_bytes > 0
      case status // 100
      when 2 then @s2xx += 1
      when 3 then @s3xx += 1
      when 4 then @s4xx += 1
      when 5 then @s5xx += 1
      end
      @bots += 1 if is_bot
      @threats += 1 if is_threat
    end

    def merge!(other : Bucket)
      @requests += other.requests
      @bytes += other.bytes
      @s2xx += other.s2xx
      @s3xx += other.s3xx
      @s4xx += other.s4xx
      @s5xx += other.s5xx
      @bots += other.bots
      @threats += other.threats
    end
  end

  private struct PersistedData
    include JSON::Serializable

    property version : Int32 = 1
    property minutes : Array(Bucket)
    property hours : Array(Bucket)

    def initialize(@minutes : Array(Bucket), @hours : Array(Bucket))
    end
  end

  @path : String?
  @dirty : Bool = false

  def initialize(state_dir : String? = nil, @clock : Proc(Time) = -> { Time.utc })
    @mutex = Mutex.new
    @minutes = Hash(Int64, Bucket).new
    @hours = Hash(Int64, Bucket).new
    @path = nil
    if dir = state_dir
      begin
        Dir.mkdir_p(dir, 0o700) unless Dir.exists?(dir)
        candidate = File.join(dir, "trends.json")
        @path = candidate
        load_existing(candidate)
      rescue ex
        @path = nil
        STDERR.puts "TrendsStore persistence disabled: #{ex.message}"
      end
    end
  end

  def persistent? : Bool
    @mutex.synchronize { !@path.nil? }
  end

  def record(at : Time, status : Int32, req_bytes : Int64, is_bot : Bool, is_threat : Bool)
    now = @clock.call
    event_time = at > now ? now : at
    unix = event_time.to_unix
    return if now.to_unix - unix > MAX_HOURS * HOUR_SECONDS

    @mutex.synchronize do
      if now.to_unix - unix <= MAX_MINUTES * MINUTE_SECONDS
        min_key = (unix // MINUTE_SECONDS) * MINUTE_SECONDS
        bucket = @minutes[min_key]? || Bucket.new(min_key)
        bucket.add(status, req_bytes, is_bot, is_threat)
        @minutes[min_key] = bucket
      end

      hour_key = (unix // HOUR_SECONDS) * HOUR_SECONDS
      hbucket = @hours[hour_key]? || Bucket.new(hour_key)
      hbucket.add(status, req_bytes, is_bot, is_threat)
      @hours[hour_key] = hbucket

      @dirty = true
      prune_locked(now)
    end
  end

  def snapshot(range : String, now : Time = @clock.call)
    @mutex.synchronize do
      prune_locked(now)
      now_unix = now.to_unix
      step, count, source = case range
                            when "1h"
                              {MINUTE_SECONDS, 60, @minutes}
                            when "24h"
                              {15_i64 * MINUTE_SECONDS, 96, @minutes}
                            when "7d"
                              {HOUR_SECONDS, 168, @hours}
                            when "30d"
                              {DAY_SECONDS, 30, @hours}
                            else
                              raise ArgumentError.new("Unsupported range")
                            end
      current_start = (now_unix // step) * step
      first_start = current_start - (count - 1).to_i64 * step

      rolled = Hash(Int64, Bucket).new
      source.each do |key, bucket|
        next if key < first_start || key >= current_start + step
        target_key = (key // step) * step
        agg = rolled[target_key]? || Bucket.new(target_key)
        agg.merge!(bucket)
        rolled[target_key] = agg
      end

      buckets = Array(Bucket).new(count)
      total_req = 0_i64
      total_bytes = 0_i64
      total_errors = 0_i64
      total_bots = 0_i64
      total_threats = 0_i64
      peak = 0_i64

      count.times do |idx|
        ts = first_start + idx.to_i64 * step
        bucket = rolled[ts]? || Bucket.new(ts)
        buckets << bucket
        total_req += bucket.requests
        total_bytes += bucket.bytes
        total_errors += bucket.s4xx + bucket.s5xx
        total_bots += bucket.bots
        total_threats += bucket.threats
        peak = bucket.requests if bucket.requests > peak
      end

      {
        range:        range,
        step_seconds: step,
        persistent:   !@path.nil?,
        privacy:      "Aggregate counters only; no IPs, paths, query keys or user agents.",
        generated_at: now.to_rfc3339,
        totals:       {
          requests:    total_req,
          bytes:       total_bytes,
          errors:      total_errors,
          error_rate:  total_req > 0 ? (total_errors * 100.0 / total_req).round(1) : 0.0,
          bots:        total_bots,
          threats:     total_threats,
          peak_bucket: peak,
        },
        buckets: buckets,
      }
    end
  end

  def save_if_dirty : Bool
    path : String? = nil
    payload : String? = nil
    @mutex.synchronize do
      return false unless @dirty && @path
      prune_locked(@clock.call)
      path = @path
      payload = PersistedData.new(@minutes.values.sort_by(&.t), @hours.values.sort_by(&.t)).to_json
      @dirty = false
    end
    return false unless path && payload
    tmp = "#{path}.tmp-#{Process.pid}"
    begin
      File.open(tmp, "w", 0o600) do |file|
        file << payload
        file.flush
      end
      File.chmod(tmp, 0o600) rescue nil
      File.rename(tmp, path)
      true
    rescue ex
      File.delete(tmp) rescue nil
      @mutex.synchronize { @dirty = true }
      STDERR.puts "TrendsStore save failed: #{ex.message}"
      false
    end
  end

  private def prune_locked(now : Time)
    now_unix = now.to_unix
    min_cutoff = now_unix - MAX_MINUTES * MINUTE_SECONDS
    hour_cutoff = now_unix - MAX_HOURS * HOUR_SECONDS
    @minutes.reject! { |key, _| key < min_cutoff }
    @hours.reject! { |key, _| key < hour_cutoff }
  end

  private def load_existing(path : String)
    return unless File.exists?(path)
    data = PersistedData.from_json(File.read(path))
    data.minutes.last(MAX_MINUTES).each { |bucket| @minutes[bucket.t] = bucket }
    data.hours.last(MAX_HOURS).each { |bucket| @hours[bucket.t] = bucket }
    prune_locked(@clock.call)
  rescue ex
    STDERR.puts "TrendsStore ignored unreadable file: #{ex.message}"
  end
end
