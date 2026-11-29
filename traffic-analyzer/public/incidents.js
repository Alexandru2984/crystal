(function () {
  'use strict';
  const C = window.CrystalCore;
  const $ = id => document.getElementById(id);
  const labels = {new: 'New', investigating: 'Investigating', resolved: 'Resolved'};
  const kinds = {security: 'Security activity', availability: 'Endpoint failures'};
  function node(tag, text, className) {
    const element = document.createElement(tag);
    if (text !== undefined) element.textContent = String(text);
    if (className) element.className = className;
    return element;
  }
  function count(value, label) { return value + ' ' + label + (value === 1 ? '' : 's'); }
  function moment(value) { return new Date(value).toLocaleString([], {hour12: false}); }
  function duration(first, last) {
    const seconds = Math.floor((last - first) / 1000);
    return seconds < 60 ? seconds + 's' : Math.floor(seconds / 60) + 'm ' + seconds % 60 + 's';
  }

  window.CrystalIncidents = Object.freeze({
    create({getEvents, openDialog, closeDialog, download, toast, filterRequests}) {
      const triage = new Map();
      let result = {items: [], total: 0, undated: 0};
      let selected = null;
      let fingerprint = '';

      function record(id) { return triage.get(id) || {status: 'new', notes: ''}; }
      function currentRecord(incident) {
        const saved = record(incident.id);
        if (saved.status === 'resolved' && (incident.lastSeen > saved.reviewedUntil || incident.events.length > saved.reviewedCount)) {
          const reopened = {...saved, status: 'new'};
          triage.set(incident.id, reopened);
          return reopened;
        }
        return saved;
      }
      function clear() { triage.clear(); selected = null; fingerprint = ''; }
      function save() {
        if (!selected) return;
        const status = Object.hasOwn(labels, $('incident-status').value) ? $('incident-status').value : 'new';
        triage.delete(selected.id);
        triage.set(selected.id, {status, notes: $('incident-notes').value.slice(0, 1000), reviewedUntil: selected.lastSeen, reviewedCount: selected.events.length});
        if (triage.size > 200) {
          triage.delete(triage.keys().next().value);
          toast('The oldest in-tab annotation was removed to keep the 200-case limit.');
        }
        $('incident-notes-count').textContent = $('incident-notes').value.length + ' / 1,000 · Stored in this tab';
        render(true);
      }
      function cell(row, text) { const element = node('td', text); row.append(element); return element; }
      function review(incident) {
        // A dialog is a captured snapshot, so incoming requests never overwrite notes/evidence.
        selected = {...incident, tags: [...incident.tags], events: [...incident.events]};
        $('incident-title').textContent = kinds[incident.kind];
        $('incident-subject').textContent = incident.subject;
        $('incident-detail-severity').textContent = incident.severity;
        $('incident-detail-severity').className = 'incident-severity severity-' + incident.severity;
        $('incident-window').textContent = moment(incident.firstSeen) + ' — ' + moment(incident.lastSeen);
        $('incident-detail-count').textContent = count(incident.events.length, 'observed request') + ' · ' + count(incident.errorCount, 'error') + ' · max score ' + incident.maxScore;
        $('incident-signatures').textContent = incident.tags.length ? incident.tags.join(' · ') : 'No signature match; grouped from HTTP 5xx responses.';
        $('incident-status').value = currentRecord(incident).status;
        $('incident-notes').value = record(incident.id).notes;
        $('incident-notes-count').textContent = $('incident-notes').value.length + ' / 1,000 · Stored in this tab';
        $('incident-filter-requests').textContent = incident.kind === 'security' ? 'Filter source in requests' : 'Filter endpoint in requests';
        const target = $('incident-timeline');
        target.replaceChildren();
        incident.events.slice(-100).forEach(event => {
          const row = node('tr');
          cell(row, new Date(C.timestamp(event.time)).toLocaleTimeString([], {hour12: false}));
          cell(row, event.method);
          cell(row, event.status);
          const path = cell(row, event.path);
          path.className = 'path-cell'; path.title = event.path;
          cell(row, event.threat_tag || '—');
          target.append(row);
        });
        $('incident-evidence-scope').textContent = 'Newest ' + Math.min(100, incident.events.length) + ' of ' + incident.events.length + ' captured requests, in chronological order. This snapshot stays fixed while the dialog is open.';
        openDialog('incident-modal');
      }
      function render(active) {
        const minimum = $('incident-severity').value;
        const kind = $('incident-kind').value;
        const status = $('incident-triage-filter').value;
        result = C.incidents(getEvents(), active ? {
          kind, minSeverity: minimum, triage: status, sort: $('incident-sort').value,
          stateFor: (id, incident) => currentRecord(incident).status
        } : {});
        $('incident-badge').textContent = result.total;
        if (!active) return;
        const items = result.items;
        $('incident-count').textContent = items.length + ' of ' + result.matched + ' matches shown · ' + result.total + ' clusters in the filtered sample';
        $('incident-undated').hidden = !result.undated;
        $('incident-undated').textContent = result.undated + ' matching records have invalid timestamps and were excluded from correlation.';
        $('incident-limit-note').hidden = result.matched <= 50;
        const next = JSON.stringify([items.map(item => [item.id, item.events.length, item.lastSeen, item.maxScore, item.severity, currentRecord(item).status]), minimum, kind, status, $('incident-sort').value]);
        if (next === fingerprint) return;
        fingerprint = next;
        const target = $('incident-list');
        const focused = document.activeElement?.dataset.incident;
        target.replaceChildren();
        items.forEach(incident => {
          const card = node('article', undefined, 'card incident-card');
          const header = node('div', undefined, 'incident-card-heading');
          header.append(node('span', kinds[incident.kind], 'incident-kind-label'), node('span', incident.severity, 'incident-severity severity-' + incident.severity));
          const subject = node('h3', incident.subject, 'incident-subject'); subject.title = incident.subject;
          const tags = node('p', incident.tags.length ? incident.tags.join(' · ') : 'HTTP 5xx responses', 'incident-tags');
          const metrics = node('p', count(incident.events.length, 'request') + ' · ' + count(incident.errorCount, 'error') + ' · ' + duration(incident.firstSeen, incident.lastSeen), 'incident-card-metrics');
          const time = node('time', moment(incident.lastSeen), 'incident-last-seen'); time.dateTime = new Date(incident.lastSeen).toISOString();
          const footer = node('div', undefined, 'incident-card-footer');
          const button = node('button', 'Review incident', 'btn btn-secondary incident-review');
          button.type = 'button'; button.dataset.incident = incident.id;
          button.setAttribute('aria-label', 'Review ' + kinds[incident.kind].toLowerCase() + ' for ' + incident.subject + ', ' + moment(incident.firstSeen));
          button.addEventListener('click', () => review(incident));
          footer.append(node('span', labels[currentRecord(incident).status], 'incident-triage-state'), button);
          card.append(header, subject, tags, metrics, time, footer);
          target.append(card);
        });
        if (!items.length) target.append(node('p', result.total ? 'No incidents match these severity, kind and triage filters.' : 'No signature matches or HTTP 5xx responses in the filtered retained sample.', 'empty-state incident-empty'));
        if (focused) [...target.querySelectorAll('[data-incident]')].find(button => button.dataset.incident === focused)?.focus({preventScroll: true});
      }
      ['incident-severity', 'incident-kind', 'incident-triage-filter', 'incident-sort'].forEach(id => $(id).addEventListener('change', () => render(true)));
      $('incident-reset-filters').addEventListener('click', () => {
        ['incident-severity', 'incident-kind', 'incident-triage-filter'].forEach(id => { $(id).value = ''; });
        $('incident-sort').value = 'severity'; render(true);
      });
      $('incident-status').addEventListener('change', save);
      $('incident-notes').addEventListener('input', save);
      $('incident-close').addEventListener('click', () => closeDialog('incident-modal'));
      $('incident-filter-requests').addEventListener('click', () => {
        if (!selected) return;
        closeDialog('incident-modal'); filterRequests(selected);
      });
      $('incident-export-summary').addEventListener('click', () => {
        if (!selected) return;
        download(JSON.stringify(C.incidentBundle(selected), null, 2), 'crystal-incident-summary-' + Date.now() + '.json', 'application/json');
      });
      $('incident-export-markdown').addEventListener('click', () => {
        if (!selected) return;
        download(C.incidentMarkdown(selected), 'crystal-incident-summary-' + Date.now() + '.md', 'text/markdown');
      });
      $('incident-export-private').addEventListener('click', () => {
        if (!selected) return;
        const note = record(selected.id);
        download(JSON.stringify(C.incidentBundle(selected, {privateDetails: true, triage: note.status, notes: note.notes}), null, 2), 'crystal-private-evidence-' + Date.now() + '.json', 'application/json');
        toast('Private evidence includes source or endpoint details and in-tab notes.');
      });
      return Object.freeze({render, clear});
    }
  });
})();
