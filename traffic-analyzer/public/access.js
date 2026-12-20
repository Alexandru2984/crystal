(function () {
  'use strict';
  const $ = id => document.getElementById(id);
  const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

  function node(tag, text, className) {
    const el = document.createElement(tag);
    if (text !== undefined) el.textContent = String(text);
    if (className) el.className = className;
    return el;
  }

  function decodeBase32(input) {
    const clean = String(input || '').replace(/[\s=-]+/g, '').toUpperCase();
    if (!clean) return null;
    let bits = 0;
    let value = 0;
    const out = [];
    for (let i = 0; i < clean.length; i++) {
      const idx = BASE32.indexOf(clean[i]);
      if (idx < 0) return null;
      value = (value << 5) | idx;
      bits += 5;
      if (bits >= 8) {
        bits -= 8;
        out.push((value >>> bits) & 0xff);
      }
    }
    return new Uint8Array(out);
  }

  async function verifyDraftTotp(secretB32, code) {
    if (!/^\d{6}$/.test(code) || !globalThis.crypto?.subtle) return false;
    const keyBytes = decodeBase32(secretB32);
    if (!keyBytes || keyBytes.length < 10) return false;
    const key = await crypto.subtle.importKey('raw', keyBytes, {name: 'HMAC', hash: 'SHA-1'}, false, ['sign']);
    const stepNow = Math.floor(Date.now() / 30000);
    for (const delta of [-1, 0, 1]) {
      const buf = new ArrayBuffer(8);
      const view = new DataView(buf);
      const step = stepNow + delta;
      view.setUint32(0, Math.floor(step / 0x100000000));
      view.setUint32(4, step >>> 0);
      const sig = new Uint8Array(await crypto.subtle.sign('HMAC', key, buf));
      const offset = sig[sig.length - 1] & 0x0f;
      const bin = ((sig[offset] & 0x7f) << 24) | ((sig[offset + 1] & 0xff) << 16) | ((sig[offset + 2] & 0xff) << 8) | (sig[offset + 3] & 0xff);
      const otp = String(bin % 1000000).padStart(6, '0');
      if (otp === code) return true;
    }
    return false;
  }

  function eventClass(name) {
    if (name.includes('failure') || name.includes('blocked')) return 'audit-bad';
    if (name.includes('success') || name === 'server_started') return 'audit-good';
    return 'audit-neutral';
  }

  function formatTime(iso) {
    const parsed = Date.parse(iso);
    return Number.isFinite(parsed) ? new Date(parsed).toLocaleString([], {hour12: false}) : iso;
  }

  window.CrystalAccess = Object.freeze({
    create({api, post, copy, toast, sessionExpired, ipButton}) {
      let busy = false;
      let draftSecret = '';

      async function load() {
        if (busy) return;
        busy = true;
        try {
          const data = await api('/api/security');
          render(data);
        } catch (err) {
          toast(err.message || 'Could not load security center.');
        } finally {
          busy = false;
        }
      }

      function render(data) {
        const badge = $('mfa-status-badge');
        badge.textContent = data.mfa.enabled ? 'Enabled (TOTP)' : 'Not configured';
        badge.className = 'badge ' + (data.mfa.enabled ? 'badge-2xx' : 'badge-4xx');
        $('mfa-config-source').textContent = 'Source: ' + data.mfa.configured_via + (data.mfa.enabled ? ' · Replay guard active' : '');
        $('session-policy-summary').textContent = 'Absolute TTL ' + data.session_policy.ttl_hours + 'h · Idle timeout ' + data.session_policy.idle_minutes + 'm · Cookie ' + data.session_policy.cookie + ' · Max ' + data.session_policy.max_viewers + ' live viewers';
        $('audit-persistence-badge').textContent = data.audit_persistent ? 'Persistent (mode 0600)' : 'Memory only';
        $('audit-persistence-badge').className = 'badge ' + (data.audit_persistent ? 'badge-2xx' : 'badge-4xx');

        const tbody = $('sessions-tbody');
        tbody.replaceChildren();
        (data.active_sessions || []).forEach(sess => {
          const row = node('tr');
          const idCell = node('td');
          idCell.append(node('span', sess.id.slice(0, 8), 'mono-text'));
          if (sess.current) idCell.append(document.createTextNode(' '), node('span', 'This device', 'badge badge-2xx'));
          const ipCell = node('td');
          ipCell.append(ipButton(sess.ip));
          const uaCell = node('td', sess.user_agent || 'Unknown', 'path-cell');
          uaCell.title = sess.user_agent || 'Unknown';
          const created = node('td', formatTime(sess.created_at), 'time-cell');
          const seen = node('td', formatTime(sess.last_seen), 'time-cell');
          const action = node('td');
          const revoke = node('button', sess.current ? 'Sign out' : 'Revoke', 'btn btn-sm btn-secondary');
          revoke.type = 'button';
          revoke.addEventListener('click', async () => {
            try {
              const res = await post('/api/sessions/' + encodeURIComponent(sess.id) + '/revoke');
              if (res.self) return sessionExpired();
              toast('Session revoked.');
              load();
            } catch (err) {
              toast(err.message);
            }
          });
          action.append(revoke);
          row.append(idCell, ipCell, uaCell, created, seen, action);
          tbody.append(row);
        });
        if (!tbody.children.length) {
          const row = node('tr');
          const td = node('td', 'No active sessions.', 'empty-state');
          td.colSpan = 6;
          row.append(td);
          tbody.append(row);
        }

        const auditBody = $('audit-tbody');
        auditBody.replaceChildren();
        (data.audit_events || []).forEach(entry => {
          const row = node('tr');
          row.append(node('td', formatTime(entry.at), 'time-cell'));
          const evt = node('td');
          evt.append(node('span', entry.event, 'badge ' + eventClass(entry.event)));
          row.append(evt);
          const ipCell = node('td');
          if (/^[\da-f:.]{3,45}$/i.test(entry.ip)) ipCell.append(ipButton(entry.ip));
          else ipCell.textContent = entry.ip || '—';
          row.append(ipCell);
          const detail = node('td', entry.detail || '—', 'path-cell');
          detail.title = entry.detail || '';
          row.append(detail);
          auditBody.append(row);
        });
        if (!auditBody.children.length) {
          const row = node('tr');
          const td = node('td', 'No authentication events recorded yet.', 'empty-state');
          td.colSpan = 4;
          row.append(td);
          auditBody.append(row);
        }
        $('access-badge').textContent = (data.active_sessions || []).length;
      }

      $('btn-refresh-security').addEventListener('click', load);
      $('btn-revoke-others').addEventListener('click', async () => {
        if (!confirm('Sign out all other operator sessions?')) return;
        try {
          const res = await post('/api/sessions/revoke-others');
          toast('Revoked ' + res.revoked + ' other session(s).');
          load();
        } catch (err) { toast(err.message); }
      });
      $('btn-revoke-all').addEventListener('click', async () => {
        if (!confirm('Sign out every session including this one?')) return;
        try {
          await post('/api/sessions/revoke-all');
          sessionExpired();
        } catch (err) { toast(err.message); }
      });
      $('btn-generate-totp').addEventListener('click', async () => {
        try {
          const res = await post('/api/security/totp/preview');
          draftSecret = res.secret;
          $('totp-secret-grouped').textContent = res.secret.replace(/(.{4})/g, '$1 ').trim();
          $('totp-env-line').textContent = res.env_line;
          $('totp-uri').textContent = res.uri;
          $('totp-test-result').textContent = '';
          $('totp-test-code').value = '';
          $('totp-setup-panel').hidden = false;
        } catch (err) { toast(err.message); }
      });
      $('btn-copy-totp-secret').addEventListener('click', () => copy(draftSecret));
      $('btn-copy-totp-env').addEventListener('click', () => copy($('totp-env-line').textContent));
      $('btn-copy-totp-uri').addEventListener('click', () => copy($('totp-uri').textContent));
      $('totp-verify-form').addEventListener('submit', async event => {
        event.preventDefault();
        const code = $('totp-test-code').value.trim();
        const ok = await verifyDraftTotp(draftSecret, code);
        const result = $('totp-test-result');
        result.textContent = ok
          ? 'Code matches! Save the ADMIN_TOTP_SECRET line in /etc/traffic-analyzer/app.env and restart the service.'
          : 'Code does not match. Check your device clock and secret.';
        result.className = ok ? 'totp-ok' : 'totp-err';
      });

      return Object.freeze({load});
    }
  });
})();
