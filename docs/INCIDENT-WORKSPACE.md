# Incident workspace

The Incidents tab turns the filtered retained request sample into reviewable activity clusters. It is a passive investigation aid. A signature match or server error does not establish a compromise, a successful attack or a site-wide outage.

## Correlation and scope

- Signature-bearing requests are grouped by exact source IP, including multiple signatures from that source.
- Other HTTP 5xx requests are grouped by exact endpoint, ignoring query strings, across source IPs. A signature-bearing 5xx request belongs to the security cluster only; it is not counted twice.
- A gap strictly greater than five minutes between matching events starts a new cluster. This is an inactivity rule, not an arbitrary five-minute clock bucket.
- Invalid/impossible timestamps are excluded and counted. Supported access timestamps are Nginx combined-log timestamps and strict RFC3339 values. Displayed times use the browser's local time zone; private exports use UTC.
- At most 1,000 retained requests are considered. Global request filters apply first. Incident kind/severity/triage filters and ordering apply before the 50-card display limit, so endpoint failures remain discoverable during a high-volume signature burst.
- Critical means a maximum signature score of at least 90. High means a score of at least 70 or at least 10 clustered requests. Other clusters are medium. These are review priorities, not confidence scores.

Use Highest severity, Most recent or Most requests depending on the investigation. The count distinguishes all correlated clusters, matching clusters and the displayed cards. Buffer eviction, reconnects and changed filters can change cluster boundaries; this is a bounded view, not durable historical storage.

## Review and triage

Open a card to capture its currently observed evidence. The dialog keeps that snapshot fixed while new traffic arrives; close and reopen it to capture newer evidence. It shows the newest 100 captured requests chronologically, the time range, signature tags, errors and maximum signature score.

Choose New, Investigating or Resolved and write up to 1,000 characters of notes. Edits are stored automatically in this tab only, in a bounded 200-entry map. They are not written to browser localStorage, sent to the server or shared with another operator. Reloading or clearing the retained view clears these annotations. An incident key uses its source/endpoint and first observation; if the buffer or filters produce a different key, its annotations do not carry across.

A resolved cluster reopens as New if additional matching activity becomes visible (later activity or a larger observed event count). Notes are retained while the key remains the same. This avoids silently hiding new evidence behind a resolved marker. Investigating stays Investigating as activity continues.

Filter source/endpoint in requests transfers the subject to the request stream. Source matching is exact. The new `endpoint:/api/orders` operator matches the complete path, including case, while ignoring query strings; it does not match `/api/orders/123`. This transfer shows matching retained requests, not only the dialog's captured time range.

Keyboard Tab/Shift+Tab remains inside the dialog, including when the private export details are collapsed. Escape closes it and restores focus; if the original card was filtered out, focus returns to the Incidents tab. Space toggles focused disclosure controls without pausing the stream.

## Export choices

**Summary JSON / Markdown** omits source IPs, URLs and query keys, absolute event times, user agents, referrers, operator notes and incident identifiers. It contains kind, severity, aggregate counts, known signature labels, HTTP categories/methods and at most 60 relative activity buckets. Arbitrary method/tag text is reduced to known labels. The summary is generated locally; these omissions are not a claim of mathematical anonymity or tamper-proof provenance.

**Private evidence JSON** is a separate action under Private investigation evidence. It adds source/endpoint details, exact UTC times, current triage and notes, and the newest 100 captured request records. The export reports the total observed count and the evidence sample limit. User agents and referrers are omitted here as well. Query values were redacted at ingestion, but path segments, query keys and operator notes can still contain sensitive data.

Exports are generated from the dialog's captured snapshot. New live activity does not get silently added to an already-open evidence bundle. Keep detailed incident material in a restricted destination and share the summary when those identifiers are unnecessary.
