# Windows Suricata SOC Lab

A Windows-first network IDS lab using Suricata, custom local rules, and clearly separated synthetic alert samples. The current sensor profile targets the VirtualBox Host-only subnet so early tests stay inside the lab.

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
python -m streamlit run dashboard/app.py
```

The default **Auto** source reads `logs/eve.json` and falls back to the labeled sample JSONL when there are no alert records. The sidebar can also load a chosen local EVE file, accept an uploaded EVE JSONL file, or generate random/all/selected synthetic scenarios in memory. The dashboard includes severity metrics, source/signature charts, an hourly timeline, table filters, alert details, and filtered CSV download.

Run analyzer and dashboard unit tests with:

```powershell
python -m pytest -q
```

## Validation status

Phase 1 complete: the Windows sensor config, eight local rules, rule notes, run script, and synthetic-alert generator are in place. Suricata 8.0.8 `-T` successfully loaded all eight project rules with zero rule failures. The sample JSONL has eight records and every record is marked `mock: true`.

Phase 2 complete: the parser handles empty files, malformed JSONL, non-alert events, and missing fields; the dashboard renders using sample fallback; and the unit suite passes (8 tests). Pytest reports one deprecation warning from the installed AnyIO plugin; it does not fail the tests.

Suricata was also observed starting on the Host-only Npcap interface with a separate temporary ICMP rule after elevation. The project rule pack has not yet produced alert evidence. Positive/negative traffic tests and EVE validation remain future phases.
