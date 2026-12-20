require "./spec_helper"

describe TelemetryPrivacy do
  it "redacts every query value including unknown credential keys" do
    TelemetryPrivacy.url("/callback?code=secret&custom=private#token").should eq("/callback?code=[redacted]&custom=[redacted]")
    TelemetryPrivacy.url("https://user:pass@example.com/path?jwt=abc").should eq("https://[redacted]@example.com/path?jwt=[redacted]")
  end

  it "redacts request URLs and credentials embedded in error lines" do
    result = TelemetryPrivacy.error(%(request: "GET /callback?code=secret HTTP/1.1", token=private))
    result.should_not contain("secret")
    result.should_not contain("private")
  end

  it "evaluates raw query signatures before redacting the event and profile" do
    line = %[198.51.100.80 - - [05/Nov/2026:03:35:16 +0200] "GET /search?q=UNION%20SELECT&token=secret HTTP/1.1" 403 10 "https://example.com/?code=private" "Mozilla"]
    event = LogParser.parse_access(line).not_nil!
    event.threat_tag.should eq("SQLi")
    event.path.should_not contain("secret")
    event.referer.should_not contain("private")
    IP_PROFILE_MANAGER.get_profile(event.ip).not_nil!.recent_paths.first.should eq(event.path)
  end
end

describe SecurityPolicy do
  it "never trusts forwarding headers from a direct peer" do
    request = HTTP::Request.new("POST", "/login", HTTP::Headers{"CF-Connecting-IP" => "1.2.3.4", "X-Forwarded-For" => "1.2.3.5", "X-Real-IP" => "1.2.3.6"})
    request.remote_address = Socket::IPAddress.new("198.51.100.1", 1234)
    SecurityPolicy.client_ip(request).should eq("198.51.100.1")
    request.remote_address = Socket::IPAddress.new("127.0.0.1", 1234)
    SecurityPolicy.client_ip(request).should eq("1.2.3.6")
    request.headers["X-Real-IP"] = "1.2.3.6, 1.2.3.7"
    SecurityPolicy.client_ip(request).should eq("127.0.0.1")
  end

  it "requires an exact origin and exact public path" do
    request = HTTP::Request.new("POST", "/login", HTTP::Headers{"Origin" => "#{SecurityPolicy::ORIGIN}.evil.test"})
    SecurityPolicy.allowed_origin?(request).should be_false
    SecurityPolicy::PUBLIC_PATHS.includes?("/health/private").should be_false
  end

  it "groups IPv6 addresses by /64 and unwraps IPv4-mapped addresses for throttling" do
    SecurityPolicy.throttle_key("2001:db8:1:2::1").should eq("2001:db8:1:2::/64")
    SecurityPolicy.throttle_key("2001:db8:1:2:ffff::99").should eq("2001:db8:1:2::/64")
    SecurityPolicy.throttle_key("2001:db8:1:3::1").should eq("2001:db8:1:3::/64")
    SecurityPolicy.throttle_key("::ffff:192.0.2.10").should eq("192.0.2.10")
    SecurityPolicy.throttle_key("192.0.2.10").should eq("192.0.2.10")
  end
end

describe RateLimiter do
  it "prunes expired entries instead of blindly locking out new clients when full" do
    limiter = RateLimiter.new(max_attempts: 2, window: 1.millisecond, lockout: 1.millisecond)
    4096.times { |i| limiter.record_failure("192.0.2.#{i % 256}.#{i // 256}") }
    sleep 5.milliseconds
    limiter.check("203.0.113.9").should eq({false, 0})
    limiter.record_failure("203.0.113.9")
    limiter.size.should eq(1)
  end
end

describe IpProfileManager do
  it "preserves parsed log timestamps instead of overwriting them with wall clock time" do
    manager = IpProfileManager.new(capacity: 4)
    earlier = Time.utc(2026, 11, 5, 1, 35, 16)
    manager.record("192.0.2.55", "/", 200, "Mozilla", ThreatEvaluation.new, earlier)
    profile = manager.get_profile("192.0.2.55").not_nil!
    profile.first_seen.should eq("2026-11-05 01:35:16 UTC")
    profile.last_seen.should eq("2026-11-05 01:35:16 UTC")
  end
end

describe SessionManager do
  it "expires idle sessions without extending them through socket validation" do
    now = Time.utc
    manager = SessionManager.new(ttl: 24.hours, idle_ttl: 1.hour, clock: -> { now })
    token = manager.create("admin", "127.0.0.1", "spec")
    now += 59.minutes
    manager.valid?(token, touch: false).should be_true
    now += 2.minutes
    manager.valid?(token, touch: false).should be_false
  end

  it "enforces absolute expiry even with active HTTP requests" do
    now = Time.utc
    manager = SessionManager.new(ttl: 2.hours, idle_ttl: 1.hour, clock: -> { now })
    token = manager.create("admin", "127.0.0.1", "spec")
    3.times do
      now += 40.minutes
      manager.valid?(token).should be_true
    end
    now += 1.minute
    manager.valid?(token).should be_false
  end
end

describe DefconMonitor do
  it "keeps severity for the full rolling window and recovers after expiry" do
    now = Time.utc
    monitor = DefconMonitor.new(clock: -> { now })
    monitor.record_threat(95)
    now += 10.seconds
    monitor.tick.should eq(1)
    now += 50.seconds
    monitor.tick.should eq(5)
    monitor.threat_count_last_min.should eq(0)
  end
end

describe IpProfileManager do
  it "bounds profiles, user agents and recent paths under unique-input floods" do
    manager = IpProfileManager.new(capacity: 2)
    30.times { |i| manager.record("192.0.2.1", "/#{i}", 200, "agent-#{i}", ThreatEvaluation.new) }
    profile = manager.get_profile("192.0.2.1").not_nil!
    profile.user_agents.size.should eq(16)
    profile.recent_paths.size.should eq(10)
    manager.record("192.0.2.2", "/", 200, "ua", ThreatEvaluation.new)
    manager.record("192.0.2.3", "/", 200, "ua", ThreatEvaluation.new)
    manager.stats[:total_ips].should eq(2)
    manager.stats[:evicted_profiles].should eq(1)
    manager.get_profile("192.0.2.1").should be_nil
  end
end

describe LogParser do
  it "does not invent bursts when seeding historical requests" do
    30.times do
      line = %[192.0.2.90 - - [05/Nov/2026:03:35:16 +0200] "GET / HTTP/1.1" 200 10 "-" "Mozilla"]
      LogParser.parse_access(line, live: false).not_nil!.threat_score.should eq(0)
    end
  end

  it "rejects oversized records and invalid client identities" do
    LogParser.parse_access("x" * 16_385).should be_nil
    line = %[invalid-ip - - [05/Nov/2026:03:35:16 +0200] "GET / HTTP/1.1" 200 10 "-" "Mozilla"]
    LogParser.parse_access(line).should be_nil
  end
end

describe SocketMessageBuffer do
  it "rejects oversized fragmented messages before buffering them" do
    buffer = SocketMessageBuffer.new
    buffer.write(Bytes.new(4096))
    expect_raises(IO::Error) { buffer.write(Bytes.new(1)) }
    buffer.size.should eq(4096)
  end
end

describe ThreatEngine do
  it "detects encoded config probes and double-encoded traversal" do
    ThreatEngine.evaluate("/%2eenv", "Mozilla", false).tag.should eq("Sensitive Probe")
    ThreatEngine.evaluate("/?file=%252e%252e%252fetc%252fpasswd", "Mozilla", false).tag.should eq("Path Traversal")
  end
end

describe TelemetryPrivacy do
  it "escapes Markdown delimiters and raw HTML in downloadable reports" do
    result = TelemetryPrivacy.markdown("`<img src=x onerror=evil()>|\n")
    result.should_not contain("<img")
    result.should_not contain("`")
    result.should_not contain("|")
    result.should_not contain("\n")
  end
end
