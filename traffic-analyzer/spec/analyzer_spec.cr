require "./spec_helper"

describe LogParser do
  it "parses standard Nginx combined log line" do
    line = %[185.254.97.77 - - [05/Nov/2026:03:35:16 +0200] "GET /api/v1/metrics HTTP/1.1" 200 4096 "https://example.com" "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"]
    event = LogParser.parse_access(line)
    event.should_not be_nil

    if e = event
      e.ip.should eq("185.254.97.77")
      e.method.should eq("GET")
      e.path.should eq("/api/v1/metrics")
      e.status.should eq(200)
      e.bytes.should eq(4096_i64)
      e.referer.should eq("https://example.com")
      e.user_agent.should contain("Mozilla")
      e.is_bot.should be_false
    end
  end

  it "detects bot / scanner user agents" do
    bot_line = %[10.0.0.1 - - [05/Nov/2026:03:35:16 +0200] "GET /robots.txt HTTP/1.1" 200 120 "-" "Googlebot/2.1 (+http://www.google.com/bot.html)"]
    bot_event = LogParser.parse_access(bot_line)
    bot_event.should_not be_nil
    bot_event.try(&.is_bot).should be_true

    curl_line = %[10.0.0.2 - - [05/Nov/2026:03:35:16 +0200] "POST /login HTTP/1.1" 401 500 "-" "curl/7.88.1"]
    curl_event = LogParser.parse_access(curl_line)
    curl_event.should_not be_nil
    curl_event.try(&.is_bot).should be_true
  end

  it "parses Nginx error log line" do
    line = %[2026/11/05 03:33:14 [error] 2970640#2970640: *326004 access forbidden by rule, client: 185.254.97.77, server: hooks.micutu.com, request: "GET / HTTP/1.1", host: "hooks.micutu.com"]
    err = LogParser.parse_error(line)
    err.level.should eq("error")
    err.client.should eq("185.254.97.77")
    err.server.should eq("hooks.micutu.com")
    err.message.should contain("access forbidden by rule")
  end
end

describe RingBuffer do
  it "preserves capacity and evicts oldest items in FIFO order" do
    buffer = RingBuffer(Int32).new(3)
    buffer.size.should eq(0)

    buffer.push(1)
    buffer.push(2)
    buffer.push(3)
    buffer.size.should eq(3)
    buffer.all.should eq([1, 2, 3])

    buffer.push(4)
    buffer.size.should eq(3)
    buffer.all.should eq([2, 3, 4])
  end
end

describe RateLimiter do
  it "allows attempts under threshold and blocks when threshold is reached" do
    limiter = RateLimiter.new
    test_ip = "192.168.1.100"

    blocked, _ = limiter.check(test_ip)
    blocked.should be_false

    # Record 4 failures (limit is 5)
    4.times { limiter.record_failure(test_ip) }
    blocked, _ = limiter.check(test_ip)
    blocked.should be_false

    # 5th failure triggers lockout
    limiter.record_failure(test_ip)
    blocked, remaining = limiter.check(test_ip)
    blocked.should be_true
    remaining.should be > 0

    # Reset on success
    limiter.record_success(test_ip)
    blocked, _ = limiter.check(test_ip)
    blocked.should be_false
  end
end

describe SessionManager do
  it "creates and validates session tokens" do
    mgr = SessionManager.new
    token = mgr.create("admin", "127.0.0.1", "SpecRunner")
    token.should_not be_empty
    token.size.should eq(64) # 32 bytes hex = 64 chars

    mgr.valid?(token).should be_true
    mgr.valid?("invalid_token").should be_false
    mgr.valid?(nil).should be_false

    mgr.destroy(token)
    mgr.valid?(token).should be_false
  end
end
