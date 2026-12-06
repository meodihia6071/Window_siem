# Windows Suricata SOC Lab

A Windows-first network IDS lab using Suricata, custom local rules, and clearly separated synthetic alert samples. The current sensor profile targets the VirtualBox Host-only subnet so early tests stay inside the lab.

For one-click startup, double-click [`START_LAB.bat`](START_LAB.bat). It opens the dashboard normally and requests UAC separately for Suricata. See the [Vietnamese run guide](GUIDE.md) for details and manual commands.

## Current scope

- The default is the Windows Host-only adapter and subnet `192.168.56.0/24`.
- Suricata captures one selected interface at a time. Start it from an elevated PowerShell because live capture on this setup needs Administrator access.
- The default interface argument is `192.168.56.1`, the common VirtualBox Host-only adapter address. Pass both `-Interface` and `-HomeNet` if your lab differs.
- The rules inspect network traffic; they are not Windows Event Log collection.
- To monitor Windows traffic on another interface, pass that adapter's IPv4 address and its subnet as `-Interface` and `-HomeNet`. A host sensor sees traffic delivered to or sent by the selected adapter; it does not automatically see all traffic on a switched LAN.
- `samples/mock_alerts.jsonl` contains synthetic demo records. It is not proof that any rule fired. Detection evidence must come from Suricata `eve.json`.

## Start the Windows sensor

Open PowerShell as Administrator in the project directory, then run:

```powershell
.\.venv\Scripts\Activate.ps1
.\scripts\run_windows_sensor.ps1
```

To select another local interface address:

```powershell
.\scripts\run_windows_sensor.ps1 -Interface 192.168.56.1
```

For another local interface, use its actual IPv4 address and CIDR subnet, for example `-Interface <adapter IPv4> -HomeNet <subnet/CIDR>` (replace both placeholders; do not include real log data in the repository).

The script adds Npcap's DLL directory to that PowerShell process, starts Suricata in single-thread PCAP mode, and writes EVE JSON under `logs\eve.json`. Press `Ctrl+C` to stop capture.

## Rule set

The first rule pack is in [`rules/local.rules`](rules/local.rules). Detailed logic, keyword notes, expected traffic, false-positive cases, tuning advice, and evidence status are in [`docs/detection-rules.md`](docs/detection-rules.md).

## Synthetic demo alerts

Create repeatable or random sample records without generating network traffic:

```powershell
.\.venv\Scripts\python.exe .\samples\generate_mock_alerts.py --count 16 --scenario random --seed 7 --output .\samples\mock_alerts.jsonl --force
.\.venv\Scripts\python.exe .\samples\generate_mock_alerts.py --count 2 --scenario http_traversal --output .\samples\traversal_demo.jsonl
```

Every generated record contains `mock: true` and a warning. Do not use mock records in reports as Suricata test evidence.

## EVE analyzer and dashboard

Run the dashboard from the project root:

```powershell
.\.venv\Scripts\Activate.ps1
python -m streamlit run dashboard/app.py --server.address 127.0.0.1
```

The default **Auto** source reads `logs/eve.json` and falls back to the labeled sample JSONL when there are no alert records. The sidebar can also load a chosen local EVE file, accept an uploaded EVE JSONL file, or generate random/all/selected synthetic scenarios in memory. The dashboard includes severity metrics, source/signature charts, an hourly timeline, table filters, alert details, and filtered CSV download.

Run analyzer and dashboard unit tests with:

```powershell
python -m pytest -q
```

## Validation status

Phase 1 complete: the Windows sensor config, eight local rules, rule notes, run script, and synthetic-alert generator are in place. Suricata 8.0.8 `-T` successfully loaded all eight project rules with zero rule failures. The sample JSONL has eight records and every record is marked `mock: true`.

Phase 2 complete: the parser handles empty files, malformed JSONL, non-alert events, and missing fields; the dashboard renders using sample fallback; and the unit suite passes (8 tests). Pytest reports one deprecation warning from the installed AnyIO plugin; it does not fail the tests.

Phase 3 complete for offline rule validation: `traffic/generate_test_traffic.py` creates PCAP files without sending packets. Suricata 8.0.8 loaded all eight project rules, processed the 51-packet positive PCAP, and emitted 21 real EVE alert events (SID 1000001: 14; each SID 1000002–1000008: 1). Separate five-packet SSH/RDP captures each emitted their intended SID. The 14-packet negative PCAP emitted zero alerts. Detailed results and the duplicate-alert tuning note are in [`docs/detection-rules.md`](docs/detection-rules.md). PCAP and EVE evidence stays local and ignored by Git.

This is offline simulated-PCAP evidence only. Windows live capture was previously observed starting on the VirtualBox Host-only Npcap interface with a temporary ICMP rule, but visibility of Kali-to-Windows traffic has not been established. Do not treat these PCAP results as live adapter capture evidence.

Phase 4 complete: SID 1000001 now uses `threshold:type threshold` and emits once per 20 SYN matches in the time window instead of alerting on every packet after the threshold. SSH/RDP SYN rules use `flow:to_server` and passed their five-SYN PCAP checks. Suricata `-T` loaded all eight final rules; the positive PCAP emitted 8 alerts (one for each SID), the negative PCAP emitted 0, and the isolated SSH/RDP PCAPs emitted one expected alert each. The dashboard loaded `logs/phase4-final-positive/eve.json` as a local EVE file and showed 8 rows with no synthetic warning. The unit suite passes (8 tests; one benign AnyIO deprecation warning).

To inspect the saved real Suricata EVE output in the dashboard, start Streamlit as above, choose **Local EVE file** in the sidebar, and enter `logs\phase4-final-positive\eve.json`. The output is from an offline simulated PCAP, not live Kali traffic.

Phase 5 Windows-first capture check complete; Kali verification deferred at the user's direction. Suricata 8.0.8 opened the active Windows Ethernet Npcap device and, during the short capture, EVE stats showed 10,686 kernel packets, 10,845 decoded packets, 0 kernel drops, and 0 project-rule alerts. This confirms the adapter can deliver packet traffic to Suricata, but does not show that the eight local rules matched ordinary traffic. A local HTTP server bound to the active Ethernet address returned responses to requests from Windows, but Suricata recorded no HTTP transactions on the physical Ethernet interface; local-to-self traffic did not traverse it as captured HTTP. A separate localhost Npcap loopback attempt did not initialize successfully. The capture is saved only under ignored `logs/phase5-win-ethernet/`; its non-alert EVE stats are not detection evidence. To capture host-local HTTP, use a validated loopback-capable sensor path or offline PCAP; no network settings were changed. Adapter addresses may change; check `Get-NetIPAddress -AddressFamily IPv4` before selecting an interface.

Phase 6 dashboard source-safety complete: when the selected or default EVE file exists but contains no alert events, the dashboard now shows a clear empty state instead of substituting mock data. Synthetic preview remains available through the explicit **Synthetic demo** source. The added Streamlit test covers this case; the full suite passes (9 tests, one AnyIO deprecation warning). In the current Windows Ethernet capture, Auto mode shows the zero-alert state and does not display demo records.

Phase 7 evidence/report complete: [`reports/detection-validation.md`](reports/detection-validation.md) separates offline PCAP rule results from live Windows adapter statistics, summarizes the confirmed SID results, documents potential false positives and tuning, and lists capture limitations. It contains no private adapter address or raw EVE/PCAP data.

Phase 8 one-click launcher complete: double-click [`START_LAB.bat`](START_LAB.bat). It validates project prerequisites, selects the active private Ethernet/Wi-Fi adapter (or Host-only fallback), opens Streamlit in a persistent Command Prompt window as the current user, waits for port 8501, opens the browser (or prints the manual URL), and requests UAC separately to start Suricata. Preview validation selected the active Ethernet interface and derived its `/24` HOME_NET without starting processes or capturing traffic; the dashboard health endpoint then returned `ok`. This is a launcher for the project, not a self-contained executable; the project venv, Suricata, Npcap, and project files remain required.

Phase 9 live dashboard refresh complete: the dashboard now re-reads its selected EVE source every 2 seconds by default and refreshes metrics, charts, and rows. The sidebar has a Live refresh toggle and intervals of 1, 2, 5, 10, or 30 seconds; the dashboard shows when the EVE source was last read. See [GUIDE.md](GUIDE.md). The test suite covers the default refresh state and pause toggle.

Phase 10 network activity visibility complete: the EVE parser now keeps DNS, HTTP, TLS, QUIC, and flow events as well as alerts. The Auto view reads `logs/eve.json` and by default adds the existing labeled mock alerts plus five illustrative mock network events; a checkbox turns those examples off. Tables mark each row as `SURICATA · THẬT` or `MOCK · DEMO GIẢ` and explain what the event does and does not prove. HTTP query values are omitted from the displayed resource path. In the local Windows Ethernet EVE file inspected during this phase, there were 289 real network metadata events (152 DNS, 108 QUIC, 27 flow, 2 TLS) and 0 real alert events; dashboard validation rendered those with the 5 mock examples and 8 mock alert records, all distinguished by source. The full test suite passes (11 tests, one benign AnyIO deprecation warning).

For a later capture on the currently active Ethernet adapter, first check its address and subnet with `Get-NetIPAddress -AddressFamily IPv4`; then pass those current values to `-Interface <adapter IPv4> -HomeNet <subnet/CIDR>` from elevated PowerShell. This monitors that selected interface only; it does not collect Windows Event Logs or guarantee visibility into other hosts' switched traffic.
