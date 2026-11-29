const {test} = require('node:test');
const assert = require('node:assert/strict');
const C = require('../public/core.js');
const event = {time: '29/Nov/2026:14:00:00 +0200', ip: '192.0.2.1', method: 'POST', path: '/api/login?token=[redacted]', status: 503, bytes: 12, is_bot: true, threat_score: 85, threat_tag: 'SQLi', user_agent: 'sqlmap'};
test('parses Nginx offsets into UTC', () => assert.equal(C.timestamp(event.time), Date.UTC(2026,10,29,12)));
test('combines structured predicates and selected filters', () => {
  assert.equal(C.matches(event, {query: 'status:5xx method:POST score:80 bot:true path:/api', score: 75}), true);
  assert.equal(C.matches(event, {query: 'status:4xx'}), false);
  assert.equal(C.matches(event, {query: 'bot:false'}), false);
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
