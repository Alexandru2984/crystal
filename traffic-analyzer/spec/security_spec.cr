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
