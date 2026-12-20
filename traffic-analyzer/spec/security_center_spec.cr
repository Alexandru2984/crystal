require "./spec_helper"
require "file_utils"

describe Base32 do
  it "encodes and decodes RFC 4648 vectors and rejects invalid input" do
    raw = "12345678901234567890".to_slice
    encoded = Base32.encode(raw)
    encoded.should eq("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
    Base32.decode?(encoded).should eq(raw)
    Base32.decode?("gezd-gnbv gy3tqojq=gezdgnbvgy3tqojq").should eq(raw)
    Base32.decode?("NOT*VALID!").should be_nil
    Base32.decode?("").should be_nil
  end
end

describe Totp do
  it "matches RFC 6238 SHA-1 test vectors" do
    secret = "12345678901234567890".to_slice
    # RFC 6238 Appendix B (8-digit values truncated modulo 10^6).
    Totp.code_at(secret, Time.unix(59)).should eq("287082")
    Totp.code_at(secret, Time.unix(1_111_111_109)).should eq("081804")
    Totp.code_at(secret, Time.unix(1_234_567_890)).should eq("005924")
  end

  it "prevents replay of an already accepted time step" do
    now = Time.unix(1_700_000_010)
    secret_b32 = Base32.encode("12345678901234567890".to_slice)
    verifier = Totp::Verifier.new(clock: -> { now })
    code = Totp.code_at("12345678901234567890".to_slice, now)
    verifier.verify_and_consume(secret_b32, code).should be_true
    verifier.verify_and_consume(secret_b32, code).should be_false
    # Even a previous step within skew cannot be reused once a newer step ran.
    prev_code = Totp.code_at("12345678901234567890".to_slice, now - 30.seconds)
    verifier.verify_and_consume(secret_b32, prev_code).should be_false
    # Next step succeeds.
    now += 30.seconds
    next_code = Totp.code_at("12345678901234567890".to_slice, now)
    verifier.verify_and_consume(secret_b32, next_code).should be_true
  end

  it "validates enrollment secrets and builds otpauth URIs" do
    secret = Totp.generate_secret(20)
    Totp.validate_secret!(secret).size.should eq(20)
    uri = Totp.otpauth_uri(secret, "ops@example.com")
    uri.should start_with("otpauth://totp/Crystal%20Traffic%3Aops%40example.com?")
    uri.should contain("secret=#{secret}")
    expect_raises(Exception) { Totp.validate_secret!("SHORT") }
  end
end

describe MfaChallengeManager do
  it "expires challenges and invalidates them after too many failures" do
    now = Time.utc
    manager = MfaChallengeManager.new(ttl: 5.minutes, clock: -> { now })
    token = manager.create("admin", "192.0.2.1", "spec")
    manager.get(token).should_not be_nil
    4.times { manager.record_failure(token).should be > 0 }
    manager.record_failure(token).should eq(0)
    manager.get(token).should be_nil

    token2 = manager.create("admin", "192.0.2.1", "spec")
    now += 6.minutes
    manager.get(token2).should be_nil
    manager.consume(token2).should be_nil
  end
end

describe AuthAuditLog do
  it "persists with mode 0600, reloads entries, sanitizes input and compacts" do
    dir = File.tempname("crystal-audit-")
    begin
      log = AuthAuditLog.new(dir)
      log.persistent?.should be_true
      log.record("auth_failure", "192.0.2.1", "line1\nline2\tbad")
      path = File.join(dir, "auth-audit.jsonl")
      (File.info(path).permissions.value & 0o077).should eq(0)
      610.times { |i| log.record("event_#{i}", "192.0.2.2", "detail #{i}") }

      reloaded = AuthAuditLog.new(dir)
      events = reloaded.recent(5)
      events.first.event.should eq("event_609")
      File.read_lines(path).size.should be <= AuthAuditLog::DISK_MAX_LINES
      log.recent(200).any? { |e| e.detail.includes?("\n") }.should be_false
    ensure
      FileUtils.rm_rf(dir)
    end
  end
end

describe SessionManager do
  it "exposes opaque IDs without tokens and supports selective/global revocation" do
    manager = SessionManager.new
    t1 = manager.create("admin", "192.0.2.1", "browser-1")
    t2 = manager.create("admin", "192.0.2.2", "browser-2")
    t3 = manager.create("admin", "192.0.2.3", "browser-3")
    items = manager.list(t1)
    items.size.should eq(3)
    items.count(&.[:current]).should eq(1)
    items.all? { |item| item[:id].bytesize == 16 && item[:id] != t1 && item[:id] != t2 && item[:id] != t3 }.should be_true

    id2 = manager.current_id(t2).not_nil!
    manager.revoke_by_id(id2).should be_true
    manager.valid?(t2).should be_false
    manager.valid?(t1).should be_true
    manager.revoke_others(t1).should eq(1)
    manager.valid?(t3).should be_false
    manager.valid?(t1).should be_true
    manager.revoke_all.should eq(1)
    manager.valid?(t1).should be_false
  end
end
