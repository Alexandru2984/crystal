# Incident response — private traffic workspace

Owner: the VPS operator. No staffed on-call, measured detection time or external notification integration is established by this repository.

## If an operator session or application may be compromised

1. Record UTC time, the active release name and the observed signal. Keep incident notes in a restricted location. Do not paste raw cookies, credentials or full access logs into public issues.
2. Restrict access to this vhost at the trusted ingress. If containment is urgent, stop `traffic-analyzer.service`; other VPS applications need not be stopped. Log ingestion and the dashboard will be unavailable while contained.
3. Preserve relevant service/Nginx logs, proxy changes and release checksums using operator-approved retention and access permissions. Logs can contain personal data and authentication material even when dashboard query values are redacted. Do not destroy evidence by clearing/rotating logs.
4. Restarting the service invalidates all in-memory sessions and closes existing streams. Rotate the admin password hash in the root-only environment file if credentials might be exposed. Inspect for modified release assets, unexpected Git commits and unexpected service/vhost changes before reopening access.
5. Deploy the reviewed fix with the deployment script and validate authentication, origin handling, source ingestion and negative access cases. Only then restore ingress. Use a known-good restricted release if the newest one fails.
6. Assess the actual data accessed, time window, affected services and individuals. The monitor can see logs across VPS applications; scope may extend beyond this hostname. Involve the appropriate owner/legal adviser to determine applicable notification duties and timing. Do not infer a legal deadline or affected-user count from a heuristic flag.
7. Record cause, evidence, containment and follow-up owners. Add a regression for the actual failure and update this runbook.

## If the service is unavailable or alerts appear wrong

- Verify `systemctl status`, restart count and memory first. Check the selected release and the fixed port.
- Verify `/health` locally, then the public origin. A healthy origin with a failing public route points toward the dedicated proxy/tunnel boundary.
- Check file readability, log format, ingestion freshness and rejected-line counts. Error percentages include both 4xx and 5xx. Signatures are heuristic and do not establish successful exploitation.
- Historical seeded records deliberately do not affect the live DEFCON/velocity window. Counts in the browser cover its retained sample, not all traffic ever received.
- Browser alerts stop when the tab closes, pauses or replays. They are not a replacement for a server-side pager.

## Notification draft (fill only verified facts)

At [UTC time], we identified [verified event] affecting [verified scope]. We contained it by [actions]. Potentially exposed information is [data classes and period]. We have [confirmed actions] and are investigating [unknowns]. The contact for updates is [owner/contact]. Do not send this template until the incident owner has reviewed the facts, recipients and applicable obligations.

## Local walkthrough

The automated isolated verification exercises session creation, unauthorized/origin refusals, log redaction, live ingestion and logout revocation. Deployment validation exercises a health-gated release. Walking through these technical steps is not a full incident tabletop exercise; evidence preservation, human notification and recovery coordination remain to be rehearsed by the operator.
