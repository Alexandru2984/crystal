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
      e.threat_score.should eq(0)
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

describe ThreatEngine do
  it "detects SQL Injection patterns" do
    eval1 = ThreatEngine.evaluate("/search?q=1%20UNION%20SELECT%20username,password%20FROM%20users", "Mozilla", false)
    eval1.is_threat.should be_true
    eval1.tag.should eq("SQLi")
    eval1.score.should be >= 80

    eval2 = ThreatEngine.evaluate("/item?id=' OR 1=1--", "Mozilla", false)
    eval2.is_threat.should be_true
    eval2.tag.should eq("SQLi")
  end

  it "detects Directory Traversal & LFI attacks" do
    eval1 = ThreatEngine.evaluate("/static/../../etc/passwd", "Mozilla", false)
    eval1.is_threat.should be_true
    eval1.tag.should eq("Path Traversal")

    eval2 = ThreatEngine.evaluate("/view?file=%2e%2e%2f%2e%2e%2fetc%2fshadow", "Mozilla", false)
    eval2.is_threat.should be_true
    eval2.tag.should eq("Path Traversal")
  end

  it "detects sensitive configuration and exploit probes" do
    eval_env = ThreatEngine.evaluate("/.env", "Mozilla", false)
    eval_env.is_threat.should be_true
    eval_env.tag.should eq("Sensitive Probe")

    eval_wp = ThreatEngine.evaluate("/wp-login.php", "Mozilla", false)
    eval_wp.is_threat.should be_true
    eval_wp.tag.should eq("Sensitive Probe")

    eval_git = ThreatEngine.evaluate("/.git/config", "Mozilla", false)
    eval_git.is_threat.should be_true
    eval_git.tag.should eq("Sensitive Probe")
  end

  it "detects Command Injection attempts" do
    eval_cmd = ThreatEngine.evaluate("/ping?host=127.0.0.1;cat /etc/passwd", "Mozilla", false)
    eval_cmd.is_threat.should be_true
    eval_cmd.tag.should eq("Command Injection")
    eval_cmd.score.should be >= 90
  end

  it "allows clean application paths" do
    eval_clean = ThreatEngine.evaluate("/dashboard/overview?page=2&limit=50", "Mozilla/5.0", false)
    eval_clean.is_threat.should be_false
    eval_clean.score.should eq(0)
  end
end

describe VelocityTracker do
  it "detects burst rates when threshold is exceeded" do
    tracker = VelocityTracker.new
    test_ip = "198.51.100.1"

    # 20 requests should be below threshold (25)
    20.times do
      is_burst, _ = tracker.record(test_ip)
      is_burst.should be_false
    end

    # Next 5 requests reach threshold
    is_burst = false
    5.times do
      is_burst, count = tracker.record(test_ip)
    end
    is_burst.should be_true
  end
end

describe DefconMonitor do
  it "starts at DEFCON 5 and escalates with threats" do
    monitor = DefconMonitor.new
    monitor.current_level.should eq(5)

    # Minor threat escalates to 4
    monitor.record_threat(60)
    monitor.current_level.should eq(4)

    # High severity threat escalates to DEFCON 1
    monitor.record_threat(95)
    monitor.current_level.should eq(1)
  end
end

describe IpProfileManager do
  it "aggregates intelligence per IP" do
    manager = IpProfileManager.new
    test_ip = "203.0.113.88"

    threat = ThreatEvaluation.new(true, 85, "SQLi", "SQL injection")
    manager.record(test_ip, "/users?id=1' OR 1=1", 403, "sqlmap/1.5", threat)

    profile = manager.get_profile(test_ip)
    profile.should_not be_nil

    if p = profile
      p.ip.should eq(test_ip)
      p.total_requests.should eq(1)
      p.total_errors.should eq(1)
      p.threat_count.should eq(1)
      p.max_threat_score.should eq(85)
      p.threat_tags.should contain("SQLi")
      p.user_agents.should contain("sqlmap/1.5")
    end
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

    4.times { limiter.record_failure(test_ip) }
    blocked, _ = limiter.check(test_ip)
    blocked.should be_false

    limiter.record_failure(test_ip)
    blocked, remaining = limiter.check(test_ip)
    blocked.should be_true
    remaining.should be > 0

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
    token.size.should eq(64)

    mgr.valid?(token).should be_true
    mgr.valid?("invalid_token").should be_false
    mgr.valid?(nil).should be_false

    mgr.destroy(token)
    mgr.valid?(token).should be_false
  end
end
