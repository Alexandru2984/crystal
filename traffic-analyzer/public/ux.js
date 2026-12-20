(function () {
  'use strict';
  const C = window.CrystalCore;
  const $ = id => document.getElementById(id);

  function node(tag, text, className) {
    const el = document.createElement(tag);
    if (text !== undefined) el.textContent = String(text);
    if (className) el.className = className;
    return el;
  }

  window.CrystalUX = Object.freeze({
    create({openDialog, closeDialog, copy, getActions, inspectIp, applyFilter, formatBytes}) {
      let currentEvent = null;
      let filteredActions = [];
      let selectedIndex = 0;

      function openRequestDetail(event) {
        currentEvent = event;
        const client = C.parseUserAgent(event.user_agent);
        $('req-detail-title').textContent = (event.method || 'GET') + ' ' + (event.status || '—');
        const badge = $('req-detail-badge');
        badge.textContent = event.threat_score ? event.threat_tag + ' (' + event.threat_score + ')' : client.kind;
        badge.className = 'badge ' + (event.threat_score ? 'badge-threat-flag' : event.is_bot ? 'badge-bot' : 'badge-user');
        const grid = $('req-detail-grid');
        grid.replaceChildren();
        const fields = [
          ['Timestamp', event.time || '—'],
          ['Client IP', event.ip || '—'],
          ['Method / Status', (event.method || '—') + ' · ' + (event.status ?? '—')],
          ['Bytes Sent', formatBytes(Number(event.bytes) || 0) + ' (' + (Number(event.bytes) || 0).toLocaleString() + ' B)'],
          ['Path (redacted)', event.path || '/'],
          ['Referrer (redacted)', event.referer && event.referer !== '-' ? event.referer : 'Direct / none'],
          ['Client Intelligence', client.kind + ' · ' + client.browser + ' · ' + client.os + ' · ' + client.device],
          ['User-Agent', event.user_agent || 'Unknown'],
          ['Detection', event.threat_score ? event.threat_tag + ' · Score ' + event.threat_score + ' — ' + (event.threat_reason || '') : 'No heuristic signature matched']
        ];
        fields.forEach(([label, value]) => {
          const item = node('div', undefined, 'detail-item');
          item.append(node('dt', label), node('dd', value));
          grid.append(item);
        });
        openDialog('request-modal');
      }

      $('req-close').addEventListener('click', () => closeDialog('request-modal'));
      $('req-copy-json').addEventListener('click', () => {
        if (currentEvent) copy(JSON.stringify(currentEvent, null, 2));
      });
      $('req-inspect-ip').addEventListener('click', () => {
        if (!currentEvent) return;
        const ip = currentEvent.ip;
        closeDialog('request-modal');
        inspectIp(ip);
      });
      $('req-filter-ip').addEventListener('click', () => {
        if (!currentEvent) return;
        closeDialog('request-modal');
        applyFilter('ip:' + currentEvent.ip);
      });
      $('req-filter-endpoint').addEventListener('click', () => {
        if (!currentEvent) return;
        const endpoint = String(currentEvent.path || '/').split('?')[0];
        closeDialog('request-modal');
        applyFilter('endpoint:"' + endpoint + '"');
      });
      $('req-filter-status').addEventListener('click', () => {
        if (!currentEvent) return;
        closeDialog('request-modal');
        applyFilter('status:' + currentEvent.status);
      });

      function renderPalette() {
        const query = $('cmd-input').value.trim().toLowerCase();
        const actions = getActions();
        filteredActions = actions.filter(item =>
          !query || item.label.toLowerCase().includes(query) || item.group.toLowerCase().includes(query) || (item.keywords || '').toLowerCase().includes(query)
        );
        if (query && /^[\da-f:.]{3,45}$/i.test(query)) {
          filteredActions.unshift({group: 'Quick Lookup', label: 'Inspect IP ' + query, run: () => inspectIp(query)});
        }
        if (query && !filteredActions.length) {
          filteredActions.push({group: 'Search', label: 'Filter Requests for "' + query + '"', run: () => applyFilter($('cmd-input').value.trim())});
        }
        selectedIndex = Math.min(selectedIndex, Math.max(0, filteredActions.length - 1));
        const list = $('cmd-list');
        list.replaceChildren();
        filteredActions.forEach((item, index) => {
          const btn = node('button', undefined, 'cmd-item' + (index === selectedIndex ? ' active' : ''));
          btn.type = 'button';
          btn.role = 'option';
          btn.setAttribute('aria-selected', String(index === selectedIndex));
          btn.append(node('span', item.label, 'cmd-label'), node('span', item.group, 'cmd-group'));
          btn.addEventListener('click', () => runAction(index));
          list.append(btn);
        });
      }

      function runAction(index) {
        const action = filteredActions[index];
        if (!action) return;
        closeDialog('cmd-modal');
        action.run();
      }

      function openPalette() {
        $('cmd-input').value = '';
        selectedIndex = 0;
        renderPalette();
        openDialog('cmd-modal');
        $('cmd-input').focus();
      }

      $('cmd-input').addEventListener('input', () => { selectedIndex = 0; renderPalette(); });
      $('cmd-input').addEventListener('keydown', event => {
        if (event.key === 'ArrowDown') { event.preventDefault(); selectedIndex = Math.min(filteredActions.length - 1, selectedIndex + 1); renderPalette(); }
        else if (event.key === 'ArrowUp') { event.preventDefault(); selectedIndex = Math.max(0, selectedIndex - 1); renderPalette(); }
        else if (event.key === 'Enter') { event.preventDefault(); runAction(selectedIndex); }
      });
      $('cmd-close').addEventListener('click', () => closeDialog('cmd-modal'));
      $('btn-commands')?.addEventListener('click', openPalette);

      function openShortcuts() { openDialog('shortcuts-modal'); }
      $('shortcuts-close').addEventListener('click', () => closeDialog('shortcuts-modal'));
      $('btn-shortcuts')?.addEventListener('click', openShortcuts);

      ['request-modal', 'cmd-modal', 'shortcuts-modal'].forEach(id => {
        $(id).addEventListener('click', event => { if (event.target === $(id)) closeDialog(id); });
      });

      return Object.freeze({openRequestDetail, openPalette, openShortcuts});
    }
  });
})();
