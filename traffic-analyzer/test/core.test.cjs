const {test} = require('node:test');
const assert = require('node:assert/strict');
const C = require('../public/core.js');
const event = {time: '29/Nov/2026:14:00:00 +0200', ip: '192.0.2.1', method: 'POST', path: '/api/login?token=[redacted]', status: 503, bytes: 12, is_bot: true, threat_score: 85, threat_tag: 'SQLi', user_agent: 'sqlmap'};
test('parses Nginx offsets into UTC', () => assert.equal(C.timestamp(event.time), Date.UTC(2026,10,29,12)));
test('combines structured predicates and selected filters', () => {
  assert.equal(C.matches(event, {query: 'status:5xx method:POST score:80 bot:true path:/api', score: 75}), true);
  assert.equal(C.matches(event, {query: 'status:4xx'}), false);
  assert.equal(C.matches(event, {query: 'bot:false'}), false);
  assert.equal(C.matches(event, {query: 'endpoint:/api/login'}), true);
  assert.equal(C.matches(event, {query: 'endpoint:/api/log'}), false);
  assert.equal(C.matches(event, {query: 'endpoint:/API/login'}), false);
  assert.equal(C.matches({...event, ip: '192.0.2.10'}, {query: 'ip:192.0.2.1'}), false);
  assert.equal(C.matches(event, {score: 90}), false);
  assert.equal(C.matches(event, {minutes: 5}, Date.UTC(2026,10,29,12,6)), false);
  assert.equal(C.matches(event, {query: 'ip:192.0.2.1 SQLi'}), true);
});
test('handles prototype-like untrusted keys without object mutation', () => {
  const summary = C.summary([{...event, ip: '__proto__', user_agent: 'constructor'}]);
  assert.equal(summary.ips.get('__proto__'), 1);
  assert.equal(summary.agents.get('constructor'), 1);
});
test('aggregates endpoint queries and ranks error counts', () => {
  const result = C.endpoints([event, {...event, path: '/api/login?x=[redacted]', status: 200}]);
  assert.deepEqual(result, [{path: '/api/login', requests: 2, errors: 1, threats: 2}]);
});
test('escapes every CSV column and neutralizes spreadsheet formulae', () => {
  assert.equal(C.csvCell('=HYPERLINK("evil")'), '"\'=HYPERLINK(""evil"")"');
  assert.equal(C.csvCell('\t@SUM(1)'), '"\'\t@SUM(1)"');
  assert.equal(C.csvCell('a,"b"\nc'), '"a,""b""\nc"');
  assert.ok(C.csv([{...event, path: '/a,"b"'}]).includes('"/a,""b"""'));
});

const at = seconds => new Date(Date.UTC(2026, 10, 29, 12) + seconds * 1000).toISOString();
const observed = (seconds, fields = {}) => ({...event, time: at(seconds), ...fields});
test('rejects impossible dates before filtering or incident correlation', () => {
  for (const invalid of ['31/Feb/2026:12:00:00 +0000', '29/Bad/2026:12:00:00 +0000', '29/Nov/2026:24:00:00 +0000', '29/Nov/2026:12:00:00 +0260', '2026-02-30T12:00:00Z', 'not-a-date']) assert.equal(C.timestamp(invalid), 0, invalid);
  assert.equal(C.timestamp('2024-02-29T12:00:00.123+02:00'), Date.UTC(2024, 1, 29, 10, 0, 0, 123));
});
test('correlates signatures by source and splits on inactivity rather than wall-clock buckets', () => {
  const input = [observed(600), observed(0), observed(300, {threat_tag: 'Path Traversal', threat_score: 95}), observed(901)];
  const result = C.incidents(input);
  assert.equal(result.total, 2);
  assert.equal(result.items[0].severity, 'critical');
  assert.equal(result.items[0].events.length, 3);
  assert.deepEqual(result.items[0].tags, ['Path Traversal', 'SQLi']);
  assert.equal(result.items[0].firstSeen, C.timestamp(at(0)));
  assert.equal(result.items[0].lastSeen, C.timestamp(at(600)));
  assert.equal(input[0].time, at(600), 'correlation must not mutate the stream');
  assert.equal(C.incidents([...input].reverse()).items[0].id, result.items[0].id);
});
test('correlates 5xx by endpoint across sources without counting signature events twice', () => {
  const result = C.incidents([
    observed(0, {path: '/api/orders?key=one', threat_score: 0, ip: '192.0.2.1'}),
    observed(1, {path: '/api/orders?key=two', threat_score: 0, ip: '192.0.2.2'}),
    observed(2, {path: '/api/orders', threat_score: 95}),
    observed(3, {status: 404, threat_score: 0}),
    observed(4, {time: 'invalid'})
  ]);
  assert.equal(result.total, 2);
  assert.equal(result.undated, 1);
  const outage = result.items.find(item => item.kind === 'availability');
  assert.equal(outage.subject, '/api/orders');
  assert.equal(outage.events.length, 2);
  assert.equal(result.items.reduce((sum, item) => sum + item.events.length, 0), 3);
});
test('summary exports omit identifying fields, arbitrary labels and operator notes', () => {
  const incident = C.incidents([observed(0, {ip: '192.0.2.199', path: '/private/customer-unique?secret-key=hidden', user_agent: 'private-agent', referer: 'private-referrer', method: 'secret-method', threat_tag: 'secret-tag'})]).items[0];
  const summary = C.incidentBundle(incident, {notes: 'private-operator-notes'});
  const serialized = JSON.stringify(summary) + C.incidentMarkdown(incident);
  for (const secret of ['192.0.2.199', 'customer-unique', 'secret-key', 'private-agent', 'private-referrer', 'secret-method', 'secret-tag', 'private-operator-notes', '2026-11-29']) assert.ok(!serialized.includes(secret), secret);
  assert.deepEqual(summary.method_counts, {OTHER: 1});
  assert.deepEqual(summary.signatures, ['Unclassified signature']);
  assert.equal(summary.relative_timeline[0].offset_seconds, 0);
  assert.equal(summary.private_details, undefined);
});
test('private evidence is explicit, bounded and retains the newest captured requests', () => {
  const incident = C.incidents(Array.from({length: 125}, (_, i) => observed(i, {path: '/request-' + i}))).items[0];
  const bundle = C.incidentBundle(incident, {privateDetails: true, triage: 'investigating', notes: 'x'.repeat(1100)});
  assert.equal(bundle.observed_requests, 125);
  assert.equal(bundle.private_details.evidence_count, 100);
  assert.equal(bundle.private_details.events[0].path, '/request-25');
  assert.equal(bundle.private_details.events.at(-1).path, '/request-124');
  assert.equal(bundle.private_details.notes.length, 1000);
  assert.equal(bundle.private_details.triage, 'investigating');
  assert.equal(bundle.private_details.events[0].user_agent, undefined);
});
test('correlation respects input/card limits and caps summary timeline buckets', () => {
  const result = C.incidents(Array.from({length: 2000}, (_, i) => observed(i, {ip: 'source-' + i})));
  assert.equal(result.total, 1000);
  assert.equal(result.items.length, 50);
  const incident = C.incidents(Array.from({length: 1000}, (_, i) => observed(i * 300))).items[0];
  assert.ok(C.incidentBundle(incident).relative_timeline.length <= 60);
});
test('filters and sort order apply before the card cap so lower-ranked incidents remain discoverable', () => {
  const events = [
    ...Array.from({length: 60}, (_, i) => observed(i, {ip: 'security-' + i, threat_score: 95})),
    ...Array.from({length: 3}, (_, i) => observed(100 + i, {path: '/service-' + i, threat_score: 0}))
  ];
  const failures = C.incidents(events, {kind: 'availability'});
  assert.equal(failures.total, 63);
  assert.equal(failures.matched, 3);
  assert.equal(failures.items.length, 3);
  const recent = C.incidents(events, {sort: 'recent'});
  assert.equal(recent.items[0].subject, '/service-2');
  const reviewed = C.incidents(events, {triage: 'resolved', stateFor: id => id === recent.items[0].id ? 'resolved' : 'new'});
  assert.equal(reviewed.matched, 1);
  assert.equal(reviewed.items[0].subject, '/service-2');
});
test('classifies browsers, OSes, devices, bots and scanners from user agents', () => {
  assert.deepEqual(C.parseUserAgent('Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 Chrome/130.0 Mobile Safari/537.36'), {browser: 'Chrome', os: 'Android', device: 'Mobile', kind: 'Browser'});
  assert.deepEqual(C.parseUserAgent('Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 Version/18.0 Mobile/15E148 Safari/604.1'), {browser: 'Safari', os: 'iOS', device: 'Mobile', kind: 'Browser'});
  assert.equal(C.parseUserAgent('Mozilla/5.0 compatible; Claude-SearchBot/1.0').kind, 'AI Bot');
  assert.equal(C.parseUserAgent('Googlebot/2.1 (+http://www.google.com/bot.html)').kind, 'Search Bot');
  assert.equal(C.parseUserAgent('nuclei/3.2.0').kind, 'Scanner');
  assert.equal(C.parseUserAgent('curl/8.5.0').kind, 'CLI / HTTP Client');
  assert.equal(C.parseUserAgent('-').kind, 'Unknown');
});
