module PipelineHealth
  @@mutex = Mutex.new
  @@parsed = 0_i64
  @@rejected = 0_i64
  @@last_event : Time? = nil

  def self.record(valid : Bool)
    @@mutex.synchronize do
      if valid
        @@parsed += 1
        @@last_event = Time.utc
      else
        @@rejected += 1
      end
    end
  end

  def self.snapshot
    @@mutex.synchronize do
      {parsed_live: @@parsed, rejected_lines: @@rejected, last_event_at: @@last_event.try(&.to_rfc3339)}
    end
  end
end

module TelemetryOverview
  def self.source(path : String)
    info = File.info?(path)
    {available: File::Info.readable?(path), modified_at: info.try(&.modification_time.to_rfc3339)}
  rescue
    {available: false, modified_at: nil}
  end

  def self.snapshot
    events = ACCESS_BUFFER.all
    endpoints = Hash(String, Tuple(Int32, Int32, Int32)).new
    events.each do |event|
      path = event.path.split('?', 2).first
      count, errors, threats = endpoints[path]? || {0, 0, 0}
      endpoints[path] = {count + 1, errors + (event.status >= 400 ? 1 : 0), threats + (event.threat_score > 0 ? 1 : 0)}
    end
    {
      generated_at:   Time.utc.to_rfc3339,
      uptime_seconds: (Time.monotonic - APP_STARTED).total_seconds.to_i64,
      pipeline:       PipelineHealth.snapshot,
      sources:        {access: source(ACCESS_LOG_PATH), error: source(ERROR_LOG_PATH)},
      retention:      {access: ACCESS_BUFFER.size, access_capacity: 1000, threats: THREAT_BUFFER.size, threat_capacity: 200, errors: ERROR_BUFFER.size, error_capacity: 100, persistent: false},
      profiles:       IP_PROFILE_MANAGER.stats,
      endpoints:      endpoints.to_a.sort_by { |_, data| {-data[1], -data[0]} }.first(15).map do |path, data|
        {path: path, requests: data[0], errors: data[1], threats: data[2], error_rate: (data[1] * 100.0 / data[0]).round(1)}
      end,
    }
  end
end
