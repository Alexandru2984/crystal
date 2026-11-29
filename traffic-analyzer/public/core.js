(function (root) {
  'use strict';
  const months = ['Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec'];
  function timestamp(value) {
    const m = /^(\d{2})\/([A-Za-z]{3})\/(\d{4}):(\d{2}):(\d{2}):(\d{2}) ([+-])(\d{2})(\d{2})$/.exec(value || '');
    if (!m) return Date.parse(value) || 0;
    const offset = (Number(m[8]) * 60 + Number(m[9])) * (m[7] === '+' ? 1 : -1);
    return Date.UTC(+m[3], months.indexOf(m[2]), +m[1], +m[4], +m[5], +m[6]) - offset * 60000;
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
      const value = token.slice(colon + 1).replace(/"/g, '').toLowerCase();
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
  function summary(events) {
    const result = {requests: events.length, errors: 0, bytes: 0, bots: 0, threats: 0, ips: new Map(), endpoints: new Map(), agents: new Map(), referrers: new Map(), tags: new Map(), attackers: new Map(), statuses: [0,0,0,0], methods: [0,0,0,0,0,0]};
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
  const core = {timestamp, matches, summary, endpoints, csvCell, csv};
  if (typeof module === 'object' && module.exports) module.exports = core;
  else root.CrystalCore = Object.freeze(core);
})(typeof window === 'object' ? window : globalThis);
