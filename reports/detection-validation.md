# Detection Validation Report

**Project:** Windows Suricata SOC Lab  
**Validation date:** 2026-12-06  
**Sensor version:** Suricata 8.0.8  
**Status:** Offline rule validation passed; Windows adapter capture opened; Kali visibility not tested by current scope.

## Scope and method

This report summarizes actual Suricata EVE output from generated PCAP files and a brief Windows live adapter capture. The PCAP generator writes files only; it does not send packets. The offline tests use RFC 5737 documentation addresses and override HOME_NET to `198.51.100.0/24`. The live capture ran on the active Windows Ethernet adapter without recording its private address here.

These are separate test types. Offline PCAP evidence validates rule matching against controlled packets. Live capture statistics validate that Suricata can open the selected Windows adapter and receive packets. Neither result implies visibility into Kali or other switched hosts.

## Offline PCAP results

| Test | Input | Suricata result | Evidence path (local, ignored) |
|---|---:|---|---|
| Positive combined scenarios | 51 packets, 3,285 bytes | 8 alerts: one each for SIDs 1000001–1000008 | `logs/phase4-final-positive/eve.json` |
| Negative normal traffic | 14 packets, 1,056 bytes | 0 alerts | `logs/phase4-final-negative/eve.json` |
| SSH SYN threshold | 5 packets, 270 bytes | 1 alert, SID 1000002 | `logs/phase4-final-ssh/eve.json` |
| RDP SYN threshold | 5 packets, 270 bytes | 1 alert, SID 1000003 | `logs/phase4-final-rdp/eve.json` |

The combined positive EVE output contains the TCP SYN burst, SSH and RDP SYN thresholds, HTTP traversal marker, SQLMap User-Agent, long hex-like DNS label, `.env` path, and HTTP password-field indicator. The rules identify observed patterns only; they do not prove successful authentication, exploitation, or credential use.

## Windows live capture result

Suricata successfully opened the active Ethernet Npcap interface. The EVE statistics during the short run recorded 10,686 kernel packets, 10,845 decoded packets, and zero kernel drops. The project rule pack produced zero alerts in that capture. This is a capture-path check, not a positive rule test.

A local HTTP server returned responses to requests sent by Windows to its own Ethernet address, but the Ethernet capture produced zero HTTP transactions. A separate Npcap loopback attempt did not initialize. The localhost requests therefore are not counted as live Suricata detection evidence. Windows-generated ICMP/ARP on the VirtualBox Host-only adapter was also observed in an earlier run, but no packet sourced by Kali was confirmed. Kali validation is deferred.

A later read of the local Windows EVE file contained 289 network metadata events: 152 DNS, 108 QUIC, 27 flow, and 2 TLS records, with zero real alert events. These records show that the adapter and EVE pipeline did capture ordinary Windows network activity. DNS/TLS/QUIC metadata can identify queried names or visible server names; it does not prove that a page fully loaded. HTTPS content and request paths remain encrypted. Raw EVE data stays local and is not included in this report.

## False-positive review and tuning

No false-positive alert was observed in the 14-packet negative PCAP or in the Windows Ethernet live capture. The offline positive PCAPs intentionally contain detection indicators, so their alerts are expected true positives for the test cases. This is not enough normal-traffic coverage to estimate a production false-positive rate.

Potential benign matches to review before broader deployment:

- **SID 1000001:** legitimate bursts, retries, or load tests can cross the 20-SYN/10-second threshold. It now emits once per threshold interval rather than on every post-threshold packet. It counts packets, not unique ports.
- **SIDs 1000002–1000003:** admin reconnects, health checks, and retries can create repeated SYNs. These rules do not inspect SSH/RDP authentication success.
- **SIDs 1000004–1000007:** authorized scanners, test URLs, documentation, and false links may contain traversal, tool-identifying, or `.env` markers.
- **SID 1000006:** long hexadecimal DNS labels may be legitimate identifiers or telemetry; correlate with host and resolver context.
- **SID 1000008:** test forms and unrelated HTTP POST fields can include `password=`. HTTPS contents are not visible to these cleartext HTTP rules.

Tuning should follow review of representative authorized traffic. Keep thresholds and scope narrow, record any exclusions with rationale, and rerun both positive and negative PCAP tests after each rule change.

## Dashboard and analyzer

The dashboard was checked with the positive EVE file: it rendered 8 alerts and 8 table rows without a synthetic-data warning. With a valid EVE file containing only statistics and no alert events, it now shows an explicit no-alert state instead of substituting mock records. Synthetic examples remain available through the explicit **Synthetic demo** source.

The project test suite passes: **9 passed**. Pytest reports one deprecation warning from the installed AnyIO plugin; it does not fail the suite.

## Limitations

- Offline PCAP results do not establish live capture of Kali traffic.
- The Windows live adapter capture contained no project-rule alert evidence.
- The live Ethernet test did not validate HTTP inspection of Windows localhost traffic; loopback capture needs separate troubleshooting or offline-PCAP analysis.
- False-positive cases above are anticipated risks, not measured rates.
- EVE, PCAPNG, and capture logs remain in ignored local `logs/` and must not be committed or shared as sanitized report data.
