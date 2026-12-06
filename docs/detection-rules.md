# Detection rule notes

The rules in `rules/local.rules` are hypotheses for IDS triage. They alert on observed network patterns; they do not establish that a login succeeded, that a host was compromised, or that a tool caused the traffic. They have not yet been verified with Suricata EVE alert evidence.

## Rule summary

| SID | Detection | Expected match | Main false positives | Candidate ATT&CK mapping |
|---:|---|---|---|---|
| 1000001 | TCP SYN burst | 20 SYN matches from one source in 10 seconds inside HOME_NET | Retries, load tests, many short connections; counts packets, not unique ports | [T1046 Network Service Discovery](https://attack.mitre.org/techniques/T1046/) |
| 1000002 | Repeated SSH connection attempts | More than 4 SYN packets from one source to TCP/22 in 60 seconds | Admin reconnects, monitoring, retries; authentication outcome is unknown | [T1021.004 SSH](https://attack.mitre.org/techniques/T1021/004/) |
| 1000003 | Repeated RDP connection attempts | More than 4 SYN packets from one source to TCP/3389 in 60 seconds | Help-desk activity, reconnects, port checks; authentication outcome is unknown | [T1021.001 RDP](https://attack.mitre.org/techniques/T1021/001/) |
| 1000004 | HTTP traversal marker | Raw URI contains `../`, `%2e%2e/`, or equivalent encoded separator | URL examples, scanners, benign path tests | Candidate [T1190](https://attack.mitre.org/techniques/T1190/); request alone does not prove exploitation |
| 1000005 | SQLMap User-Agent | HTTP User-Agent contains `sqlmap` | Spoofed test clients, security testing | Candidate [T1595.002 Vulnerability Scanning](https://attack.mitre.org/techniques/T1595/002/) |
| 1000006 | Long hex-like DNS label | DNS query contains a hex-like label at least 32 characters long | Hash-based service discovery, tracking, software telemetry | Candidate [T1071.004 DNS](https://attack.mitre.org/techniques/T1071/004/); weak heuristic only |
| 1000007 | `.env` HTTP path | HTTP URI contains `/.env` | Authorized scanners, documentation, false links | Candidate [T1190](https://attack.mitre.org/techniques/T1190/); request alone does not prove exploitation |
| 1000008 | Password field over HTTP | HTTP POST request body contains `password=` | Test forms, intentionally insecure demos, unrelated form fields | No direct mapping from this network observation alone |

## Keyword and logic notes

### SID 1000001 — TCP SYN burst

- **Hypothesis:** a high rate of connection starts inside the monitored lab may indicate service discovery.
- `alert tcp`: generate an alert for matching TCP packets.
- `$HOME_NET any -> $HOME_NET any`: only inspect lab-internal source and destination addresses; `any` is the source or destination port.
- `flow:stateless`: evaluate SYN packets without requiring a completed TCP session.
- `flags:S`: select packets carrying the SYN flag.
- `threshold:type threshold, track by_src, count 20, seconds 10`: emit one alert when the source reaches 20 matches in the window, then reset the counter; this keeps one burst from generating an alert for every later SYN.
- `classtype:attempted-recon`: label the alert as reconnaissance-like.
- `reference`: link the candidate behavior to the ATT&CK technique; this is not proof of an attack.
- **Test idea:** send 20 or more SYN packets from an authorized lab host within 10 seconds; each group of 20 matches can produce one alert.
- **Tuning:** adjust count/window after observing normal connection bursts. Thresholding limits alert volume but does not count distinct destination ports, so describe it as a SYN-burst heuristic rather than a definitive port-scan detector.

### SID 1000002 — SSH connection attempts

- **Hypothesis:** repeated TCP connection starts to SSH deserve review.
- `alert tcp any any -> $HOME_NET 22`: match any source/port to a HOME_NET destination on TCP port 22.
- `flow:to_server; flags:S`: inspect initial SYN packets in the client-to-service direction without claiming a login.
- `detection_filter:track by_src, count 4, seconds 60`: alert when a source exceeds four matching SYNs in a minute.
- **Test idea:** include five controlled TCP SYNs to a lab SSH service or closed lab port 22; the fifth should cross the configured threshold.
- **Limits/FPs:** SYN retransmissions may count; no SSH authentication messages are inspected. Never label this as brute-force success.
- **Tuning:** raise the threshold or add a known-admin source exclusion if routine monitoring creates noise.

### SID 1000003 — RDP connection attempts

- **Hypothesis:** repeated TCP connection starts to RDP deserve review.
- `3389`: standard RDP TCP destination port.
- `flow:to_server; flags:S`: inspect initial SYN packets in the client-to-service direction; it does not inspect authentication results.
- The `detection_filter` keyword has the same threshold behavior as in SID 1000002.
- **Test idea:** include five controlled TCP SYNs to a lab RDP service or closed lab port 3389; the fifth should cross the configured threshold.
- **Limits/FPs:** management tools and retries can match; the rule cannot tell whether authentication succeeded.
- **Tuning:** correlate with Windows authentication logs before assigning a brute-force or successful-login conclusion.

### SID 1000004 — HTTP directory traversal marker

- **Hypothesis:** traversal syntax in a cleartext HTTP request may be an attempt to escape a web root.
- `alert http`: use Suricata's HTTP application parser.
- `flow:established,to_server`: inspect requests in the client-to-server direction of an established flow.
- `http.uri.raw`: inspect the original request URI before normalization.
- `pcre`: match literal or percent-encoded dot-dot followed by a slash separator, case-insensitively.
- **Test idea:** send a harmless GET for `/../../demo.txt` to a lab HTTP server and confirm the alert in EVE.
- **Limits/FPs:** scanners and test pages can contain these strings; HTTPS content is encrypted unless separately decrypted.
- **Tuning:** scope to exposed web servers or add path/service context after reviewing alerts.

### SID 1000005 — SQLMap User-Agent

- **Hypothesis:** an explicit SQLMap User-Agent is a useful tool indicator for triage.
- `http.user_agent`: inspect the parsed HTTP User-Agent buffer.
- `content:"sqlmap"; nocase`: match that marker regardless of case.
- **Test idea:** send a normal HTTP request with `User-Agent: sqlmap-lab-test` to a lab web server.
- **Limits/FPs:** the header is user-controlled and can be spoofed; this rule does not detect SQL injection or exploitation.
- **Tuning:** add/remove tool markers based on observed local test tools; avoid broad generic strings such as `python` or `curl`.

### SID 1000006 — DNS long hex-like label

- **Hypothesis:** a long hex-like DNS label may be generated or encoded data and merits review.
- `alert dns`: use Suricata's DNS parser.
- `$HOME_NET any -> any 53`: inspect DNS queries from the lab to any resolver on UDP/TCP port 53.
- `dns.query`: inspect the parsed DNS query name.
- `pcre`: require a hex-like label of at least 32 characters bounded by a dot or name boundary.
- **Test idea:** query a lab resolver for `0123456789abcdef0123456789abcdef.test.invalid`.
- **Limits/FPs:** long labels and hexadecimal identifiers are not inherently malicious; DNS-over-HTTPS/TLS is not visible as DNS on port 53.
- **Tuning:** correlate repeated subdomains, response patterns, and host context. Do not alert on query length alone.

### SID 1000007 — HTTP `.env` path

- **Hypothesis:** requesting a dotenv file may indicate an attempt to find exposed secrets.
- `http.uri`: inspect the normalized HTTP URI.
- `content:"/.env"; nocase`: match the sensitive filename marker without case sensitivity.
- **Test idea:** request `/.env` from a lab HTTP server.
- **Limits/FPs:** security scanners and documentation links can generate the request; it does not establish that the file exists or was returned.
- **Tuning:** correlate with HTTP status/response size and server logs where available.

### SID 1000008 — Cleartext password field over HTTP

- **Hypothesis:** a password-like form field in a cleartext HTTP POST may expose credentials on the network.
- `http.method; content:"POST"`: restrict the match to HTTP POST requests.
- `http.request_body`: inspect the parsed request body.
- `content:"password="; nocase`: look for a common form parameter name.
- **Test idea:** submit a harmless dummy value such as `username=lab&password=not-a-real-secret` to a lab HTTP server.
- **Limits/FPs:** test pages and non-auth forms may contain this field; JSON/multipart names and HTTPS traffic may not match.
- **Tuning:** use request content only in the authorized lab; do not store real credentials in PCAPs or EVE logs.

## Offline test evidence (2026-12-06)

Suricata 8.0.8 processed generated Scapy PCAPs offline. The generator writes files only and does not send packets. Addresses `198.51.100.10` and `198.51.100.20` are TEST-NET documentation addresses, and HOME_NET was overridden to `198.51.100.0/24` for these PCAP runs. This validates packet/rule parsing, not live Windows capture or Kali-to-Windows visibility.

- The final positive PCAP run read 51 packets (3,285 bytes) and emitted 21 alert events. SID 1000001 = 14 events; each of SIDs 1000002 through 1000008 = 1 event. Separate SSH and RDP PCAPs each read 5 packets (270 bytes) and emitted one alert for SID 1000002 and SID 1000003 respectively.
- The negative PCAP run read 14 packets (1,056 bytes) and emitted zero alert events.
- EVE outputs are in ignored local paths `logs/offline-positive-final/eve.json`, `logs/offline-ssh-final/eve.json`, `logs/offline-rdp-final/eve.json`, and `logs/offline-negative-final/eve.json`. PCAPs and logs should not be committed.
- In the earlier revision, SID 1000001 used `detection_filter` and produced 14 alerts because that keyword alerts on each match after its threshold. It now uses Suricata's per-rule `threshold:type threshold` to alert at each 20-match boundary. The updated positive/negative results are recorded in README after rerunning Suricata.

Suricata documents that `threshold` emits on the configured Cth match and resets its counter, while `detection_filter` alerts on every match after the threshold ([Suricata 8.0.8 thresholding docs](https://docs.suricata.io/en/suricata-8.0.8/rules/thresholding.html)).

## Phase 4 retest (2026-12-06)

- Suricata `-T` successfully loaded the final eight rules with zero rule failures and no SSH/RDP direction warnings.
- The positive PCAP still read 51 packets (3,285 bytes) and now emits exactly 8 alerts: one each for SIDs 1000001 through 1000008. This confirms the SYN threshold now emits a single alert for this burst.
- The negative PCAP read 14 packets (1,056 bytes) and emitted zero alerts. Separate five-packet SSH and RDP PCAPs each emitted exactly one alert for the expected SID.
- Dashboard AppTest loaded `logs/phase4-final-positive/eve.json` through **Local EVE file** with no app errors, showed 8 total alerts and 8 table rows, and did not display the synthetic-data warning. The project test suite passed: 8 tests.
- Final outputs are in ignored local paths `logs/phase4-final-positive/eve.json`, `logs/phase4-final-negative/eve.json`, `logs/phase4-final-ssh/eve.json`, and `logs/phase4-final-rdp/eve.json`.

No claim is made here that Windows live capture sees Kali's Host-only traffic. Live adapter visibility still needs separate packet-capture validation.
