(function (root) {
  'use strict';
  const months = ['Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec'];
  function timestamp(value) {
    if (typeof value !== 'string') return 0;
    const nginx = /^(\d{2})\/([A-Za-z]{3})\/(\d{4}):(\d{2}):(\d{2}):(\d{2}) ([+-])(\d{2})(\d{2})$/.exec(value);
    const iso = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2})$/.exec(value);
    if (!nginx && !iso) return 0;
    const year = Number(nginx ? nginx[3] : iso[1]);
    const month = nginx ? months.indexOf(nginx[2]) : Number(iso[2]) - 1;
    const day = Number(nginx ? nginx[1] : iso[3]);
    const hour = Number((nginx || iso)[4]);
    const minute = Number((nginx || iso)[5]);
    const second = Number((nginx || iso)[6]);
    const millis = iso ? Number((iso[7] || '').padEnd(3, '0').slice(0, 3)) : 0;
    const zone = nginx ? nginx[7] + nginx[8] + ':' + nginx[9] : iso[8];
    const zoneHour = zone === 'Z' ? 0 : Number(zone.slice(1, 3));
    const zoneMinute = zone === 'Z' ? 0 : Number(zone.slice(4, 6));
    if (month < 0 || month > 11 || zoneHour > 23 || zoneMinute > 59) return 0;
    const local = new Date(Date.UTC(year, month, day, hour, minute, second, millis));
    if (local.getUTCFullYear() !== year || local.getUTCMonth() !== month || local.getUTCDate() !== day || local.getUTCHours() !== hour || local.getUTCMinutes() !== minute || local.getUTCSeconds() !== second) return 0;
    const offset = (zoneHour * 60 + zoneMinute) * (zone[0] === '-' ? -1 : 1);
    return local.getTime() - offset * 60000;
  }
  function matches(event, filters = {}, now = Date.now()) {
    const score = Number(event.threat_score || 0);
    if (score < Number(filters.score || 0)) return false;
    if (Number(filters.minutes) && timestamp(event.time) < now - Number(filters.minutes) * 60000) return false;
    const chip = filters.chip || '';
    if (chip === 'threat' && !score) return false;
    if (chip === 'error' && event.status < 400) return false;
    if (chip === 'bot' && !event.is_bot) return false;
    if (chip === 'POST' && event.method !== 'POST') return false;
    if (chip === '200' && event.status !== 200) return false;
    const haystack = [event.ip, event.path, event.method, event.status, event.user_agent, event.threat_tag].join(' ').toLowerCase();
    const tokens = String(filters.query || '').slice(0, 512).match(/(?:[^\s"]+|"[^"]*")+/g) || [];
    return tokens.every(token => {
      const colon = token.indexOf(':');
      const key = colon > 0 ? token.slice(0, colon).toLowerCase() : '';
      const literal = token.slice(colon + 1).replace(/"/g, '');
      const value = literal.toLowerCase();
      if (key === 'endpoint') return String(event.path || '/').split('?')[0] === literal;
      if (key === 'ip') return String(event.ip || '').toLowerCase() === value;
      if (['path', 'method', 'tag'].includes(key)) {
        const field = key === 'tag' ? 'threat_tag' : key;
        return String(event[field] || '').toLowerCase().includes(value);
      }
      if (key === 'status') return /^[1-5]xx$/.test(value) ? Math.floor(event.status / 100) === Number(value[0]) : String(event.status) === value;
      if (key === 'score') return /^\d{1,3}$/.test(value) && score >= Number(value);
      if (key === 'bot') return ['true', 'false'].includes(value) && Boolean(event.is_bot) === (value === 'true');
      return haystack.includes(token.replace(/"/g, '').toLowerCase());
    });
  }
  function parseUserAgent(raw) {
    const ua = String(raw || '');
    const low = ua.toLowerCase();
    if (!ua || ua === '-') return {browser: 'Unknown', os: 'Unknown', device: 'Unknown', kind: 'Unknown'};
    let browser = 'Other';
    let os = 'Other';
    let device = 'Desktop';
    let kind = 'Browser';

    if (/\$\{.*jndi:|^\(\s*\)\s*\{/.test(low)) {
      return {browser: 'Exploit Payload', os: 'Automated', device: 'Automated', kind: 'Scanner'};
    }
    if (/sqlmap|nikto|nmap|masscan|nuclei|ffuf|gobuster|dirsearch|wfuzz|feroxbuster|wpscan|acunetix|nessus|openvas|arachni|whatweb|zgrab|burpsuite|owasp zap/.test(low)) {
      kind = 'Scanner'; device = 'Automated';
      browser = (low.match(/sqlmap|nikto|nmap|masscan|nuclei|ffuf|gobuster|dirsearch|wfuzz|feroxbuster|wpscan|acunetix|nessus|openvas|arachni|whatweb|zgrab|burpsuite|owasp zap/) || ['Scanner'])[0];
      os = 'Automated';
      return {browser, os, device, kind};
    }
    if (/claudebot|claude-searchbot|gptbot|oai-searchbot|perplexitybot|bytespider|ccbot|anthropic|openai/.test(low)) {
      kind = 'AI Bot'; device = 'Bot';
      browser = (low.match(/claude-searchbot|claudebot|oai-searchbot|gptbot|perplexitybot|bytespider|ccbot/) || ['AI Bot'])[0];
      os = 'Bot';
      return {browser, os, device, kind};
    }
    if (/googlebot|bingbot|yandex|duckduckgo|baiduspider|semrush|ahrefs|slurp|crawler|spider|\bbot\b/.test(low)) {
      kind = 'Search Bot'; device = 'Bot';
      browser = (low.match(/googlebot|bingbot|yandex|duckduckgo|baiduspider|semrush|ahrefs|slurp/) || ['Crawler'])[0];
      os = 'Bot';
      return {browser, os, device, kind};
    }
    if (/curl|wget|python-requests|python|go-http-client|okhttp|node-fetch|libwww|axios|postman|insomnia|httpie/.test(low)) {
      kind = 'CLI / HTTP Client'; device = 'Automated';
      browser = (low.match(/curl|wget|python-requests|python|go-http-client|okhttp|node-fetch|axios|postman|insomnia|httpie/) || ['HTTP Client'])[0];
      os = 'Automated';
      return {browser, os, device, kind};
    }

    if (/edg\//.test(low)) browser = 'Edge';
    else if (/opr\/|opera/.test(low)) browser = 'Opera';
    else if (/firefox\//.test(low)) browser = 'Firefox';
    else if (/chrome\/|crios\//.test(low)) browser = 'Chrome';
    else if (/safari\//.test(low)) browser = 'Safari';

    if (/android/.test(low)) { os = 'Android'; device = /tablet/.test(low) ? 'Tablet' : 'Mobile'; }
    else if (/iphone|ipod/.test(low)) { os = 'iOS'; device = 'Mobile'; }
    else if (/ipad/.test(low)) { os = 'iPadOS'; device = 'Tablet'; }
    else if (/windows/.test(low)) os = 'Windows';
    else if (/mac os x|macintosh/.test(low)) os = 'macOS';
    else if (/cros/.test(low)) os = 'ChromeOS';
    else if (/linux/.test(low)) os = 'Linux';

    return {browser, os, device, kind};
  }
  function summary(events) {
    const result = {requests: events.length, errors: 0, bytes: 0, bots: 0, threats: 0, ips: new Map(), endpoints: new Map(), agents: new Map(), referrers: new Map(), tags: new Map(), attackers: new Map(), browsers: new Map(), oses: new Map(), clientTypes: new Map(), statuses: [0,0,0,0], methods: [0,0,0,0,0,0]};
    const add = (map, key) => map.set(key, (map.get(key) || 0) + 1);
    for (const e of events) {
      result.errors += e.status >= 400 ? 1 : 0;
      result.bytes += Number(e.bytes) || 0;
      result.bots += e.is_bot ? 1 : 0;
      if (e.threat_score > 0) {
        result.threats++;
        add(result.tags, e.threat_tag || 'Unknown');
        add(result.attackers, e.ip);
      }
      const category = Math.floor(e.status / 100) - 2;
      if (category >= 0 && category < 4) result.statuses[category]++;
      const method = ['GET','POST','PUT','DELETE','HEAD'].indexOf(e.method);
      result.methods[method < 0 ? 5 : method]++;
      add(result.ips, e.ip);
      add(result.endpoints, (e.path || '/').split('?')[0]);
      add(result.agents, e.user_agent || 'Unknown');
      const client = parseUserAgent(e.user_agent);
      add(result.browsers, client.browser);
      add(result.oses, client.os);
      add(result.clientTypes, client.kind === 'Browser' ? client.device + ' Browser' : client.kind);
      if (e.referer && e.referer !== '-') add(result.referrers, e.referer);
    }
    return result;
  }
  function endpoints(events) {
    const map = new Map();
    for (const e of events) {
      const path = (e.path || '/').split('?')[0];
      const item = map.get(path) || {path, requests: 0, errors: 0, threats: 0};
      item.requests++;
      item.errors += e.status >= 400 ? 1 : 0;
      item.threats += e.threat_score > 0 ? 1 : 0;
      map.set(path, item);
    }
    return [...map.values()].sort((a,b) => b.errors - a.errors || b.requests - a.requests).slice(0, 20);
  }
  function csvCell(value) {
    let text = String(value ?? '');
    if (/^[\s\x00-\x1f]*[=+@-]/.test(text)) text = "'" + text;
    return '"' + text.replace(/"/g, '""') + '"';
  }
  function csv(events) {
    const fields = ['time','method','status','path','ip','bytes','is_bot','threat_score','threat_tag','user_agent','referer'];
    return [fields.map(csvCell).join(','), ...events.map(e => fields.map(f => csvCell(e[f])).join(','))].join('\r\n');
  }
  const INCIDENT_LIMIT = 50;
  const TRIAGE_STATES = ['new', 'investigating', 'resolved'];
  const SIGNATURES = new Set(['SQLi', 'Command Injection', 'Shellshock', 'Log4Shell', 'Path Traversal', 'PHP Wrapper', 'SSRF Probe', 'XSS', 'SSTI', 'Sensitive Probe', 'Velocity Burst', 'Scanner Tool']);
  const METHODS = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS']);
  function signature(value) { return SIGNATURES.has(value) ? value : 'Unclassified signature'; }
  function method(value) { return METHODS.has(value) ? value : 'OTHER'; }
  function score(value) { return Math.min(100, Math.max(0, Number(value) || 0)); }

  // Correlation is bounded by the same retained sample as the request stream.
  // A five-minute inactivity gap starts a new cluster; clean 4xx are not incidents.
  function incidents(events, options = {}) {
    const candidates = [];
    let undated = 0;
    for (const event of events.slice(0, 1000)) {
      const kind = score(event.threat_score) > 0 ? 'security' : Number(event.status) >= 500 ? 'availability' : null;
      if (!kind) continue;
      const at = timestamp(event.time);
      if (!at) { undated++; continue; }
      const subject = kind === 'security' ? String(event.ip || 'Unknown source') : String(event.path || '/').split('?')[0];
      candidates.push({event, at, kind, subject});
    }
    candidates.sort((a, b) => a.at - b.at);
    const open = new Map();
    const groups = [];
    for (const item of candidates) {
      const key = JSON.stringify([item.kind, item.subject]);
      let group = open.get(key);
      if (!group || item.at - group.lastSeen > 300000) {
        group = {id: JSON.stringify([item.kind, item.subject, item.at]), kind: item.kind, subject: item.subject, firstSeen: item.at, lastSeen: item.at, maxScore: 0, errorCount: 0, events: [], tags: new Set()};
        groups.push(group); open.set(key, group);
      }
      group.lastSeen = item.at;
      group.maxScore = Math.max(group.maxScore, score(item.event.threat_score));
      group.errorCount += Number(item.event.status) >= 400 ? 1 : 0;
      group.events.push(item.event);
      if (score(item.event.threat_score)) group.tags.add(signature(item.event.threat_tag));
    }
    const weights = {critical: 3, high: 2, medium: 1};
    for (const group of groups) {
      group.tags = [...group.tags].sort();
      group.severity = group.maxScore >= 90 ? 'critical' : group.maxScore >= 70 || group.events.length >= 10 ? 'high' : 'medium';
    }
    let matches = groups.filter(group => (!options.kind || group.kind === options.kind) &&
      (!options.minSeverity || weights[group.severity] >= weights[options.minSeverity]) &&
      (!options.triage || (options.stateFor ? options.stateFor(group.id, group) : 'new') === options.triage));
    if (options.sort === 'recent') matches.sort((a, b) => b.lastSeen - a.lastSeen || a.id.localeCompare(b.id));
    else if (options.sort === 'volume') matches.sort((a, b) => b.events.length - a.events.length || b.lastSeen - a.lastSeen || a.id.localeCompare(b.id));
    else matches.sort((a, b) => weights[b.severity] - weights[a.severity] || b.lastSeen - a.lastSeen || b.events.length - a.events.length || a.id.localeCompare(b.id));
    return {items: matches.slice(0, INCIDENT_LIMIT), total: groups.length, matched: matches.length, undated};
  }

  function incidentBundle(incident, options = {}) {
    const events = incident.events.slice(0, 1000);
    const duration = Math.max(0, Math.floor((incident.lastSeen - incident.firstSeen) / 1000));
    const interval = Math.max(1, Math.ceil((duration + 1) / 60));
    const timeline = new Map();
    const statuses = {'1xx': 0, '2xx': 0, '3xx': 0, '4xx': 0, '5xx': 0};
    const methods = {};
    for (const event of events) {
      const status = Number(event.status);
      const category = Math.floor(status / 100) + 'xx';
      if (Object.hasOwn(statuses, category)) statuses[category]++;
      const name = method(event.method);
      methods[name] = (methods[name] || 0) + 1;
      const offset = Math.max(0, Math.floor((timestamp(event.time) - incident.firstSeen) / 1000));
      const start = Math.floor(offset / interval) * interval;
      const bucket = timeline.get(start) || {offset_seconds: start, requests: 0, errors: 0};
      bucket.requests++; bucket.errors += status >= 400 ? 1 : 0; timeline.set(start, bucket);
    }
    const bundle = {
      schema_version: 1,
      format: options.privateDetails ? 'crystal-private-incident' : 'crystal-incident-summary',
      scope: 'Filtered, retained request sample. Heuristic correlation does not confirm compromise or a successful attack.',
      kind: incident.kind,
      severity: incident.severity,
      observed_requests: events.length,
      error_requests: incident.errorCount,
      max_signature_score: incident.maxScore,
      duration_seconds: duration,
      signatures: [...new Set(incident.tags.map(signature))],
      status_counts: statuses,
      method_counts: methods,
      timeline_interval_seconds: interval,
      relative_timeline: [...timeline.values()].sort((a, b) => a.offset_seconds - b.offset_seconds),
      omitted_fields: ['IP addresses', 'URLs and query keys', 'absolute event times', 'user agents', 'referrers', 'operator notes', 'incident identifiers']
    };
    if (options.privateDetails) {
      bundle.omitted_fields = ['user agents', 'referrers'];
      bundle.private_details = {
        subject: incident.subject,
        first_seen: new Date(incident.firstSeen).toISOString(),
        last_seen: new Date(incident.lastSeen).toISOString(),
        triage: TRIAGE_STATES.includes(options.triage) ? options.triage : 'new',
        notes: String(options.notes || '').slice(0, 1000),
        evidence_limit: 100,
        evidence_count: Math.min(events.length, 100),
        // Retain the newest evidence from the frozen dialog snapshot.
        events: events.slice(-100).map(event => Object.fromEntries(['time', 'ip', 'method', 'path', 'status', 'bytes', 'is_bot', 'threat_score', 'threat_tag', 'threat_reason'].map(key => [key, event[key] ?? null])))
      };
    }
    return bundle;
  }

  function incidentMarkdown(incident) {
    const data = incidentBundle(incident);
    return [
      '# Incident summary', '', data.scope, '',
      '- Kind: ' + data.kind,
      '- Severity: ' + data.severity,
      '- Observed requests: ' + data.observed_requests,
      '- Error requests: ' + data.error_requests,
      '- Maximum signature score: ' + data.max_signature_score,
      '- Duration: ' + data.duration_seconds + ' seconds',
      '- Signatures: ' + (data.signatures.join(', ') || 'None'), '',
      '## Relative activity', '', '| Seconds from first event | Requests | Errors |', '| --- | --- | --- |',
      ...data.relative_timeline.map(bucket => '| ' + bucket.offset_seconds + ' | ' + bucket.requests + ' | ' + bucket.errors + ' |'), '',
      'This summary omits IPs, URLs, query keys, absolute event times, user agents, referrers, notes and incident identifiers.', ''
    ].join('\n');
  }

  const core = {timestamp, matches, parseUserAgent, summary, endpoints, csvCell, csv, incidents, incidentBundle, incidentMarkdown};
  if (typeof module === 'object' && module.exports) module.exports = core;
  else root.CrystalCore = Object.freeze(core);
})(typeof window === 'object' ? window : globalThis);
