require "./spec_helper"
require "file_utils"

describe TrendsStore do
  it "aggregates requests across 1h, 24h, 7d and 30d without storing personal data" do
    now = Time.utc(2026, 12, 20, 12, 30, 0)
    store = TrendsStore.new(nil, clock: -> { now })
    store.record(now - 2.minutes, 200, 150, false, false)
    store.record(now - 2.minutes, 503, 50, true, true)
    store.record(now - 20.minutes, 404, 80, false, false)
    store.record(now - 3.days, 200, 500, true, false)
    store.record(now - 45.days, 200, 999, false, false) # outside 30d window

    one_hour = store.snapshot("1h", now)
    one_hour[:buckets].size.should eq(60)
    one_hour[:totals][:requests].should eq(3)
    one_hour[:totals][:errors].should eq(2)
    one_hour[:totals][:bots].should eq(1)
    one_hour[:totals][:threats].should eq(1)

    day = store.snapshot("24h", now)
    day[:buckets].size.should eq(96)
    day[:totals][:requests].should eq(3)

    week = store.snapshot("7d", now)
    week[:buckets].size.should eq(168)
    week[:totals][:requests].should eq(4)

    month = store.snapshot("30d", now)
    month[:buckets].size.should eq(30)
    month[:totals][:requests].should eq(4)
  end

  it "persists atomically with mode 0600, reloads cleanly and ignores corrupt files" do
    dir = File.tempname("crystal-trends-")
    now = Time.utc(2026, 12, 20, 12, 30, 0)
    begin
      store = TrendsStore.new(dir, clock: -> { now })
      store.persistent?.should be_true
      store.record(now - 1.minute, 201, 420, false, false)
      store.save_if_dirty.should be_true
      store.save_if_dirty.should be_false

      path = File.join(dir, "trends.json")
      (File.info(path).permissions.value & 0o077).should eq(0)
      raw = File.read(path)
      raw.should_not contain("ip")
      raw.should_not contain("user_agent")
      raw.should_not contain("path")

      reloaded = TrendsStore.new(dir, clock: -> { now })
      reloaded.snapshot("1h", now)[:totals][:requests].should eq(1)
      reloaded.snapshot("1h", now)[:totals][:bytes].should eq(420)

      File.write(path, "{corrupt json")
      recovered = TrendsStore.new(dir, clock: -> { now })
      recovered.snapshot("1h", now)[:totals][:requests].should eq(0)
    ensure
      FileUtils.rm_rf(dir)
    end
  end
end
