# Network Intrusion Detection System

A small, deployable network IDS built around **Suricata**. Suricata inspects packets and writes JSON events to `logs/eve.json`; the Python monitor continuously consumes those alerts, records them in SQLite, and invokes a safe response workflow. A Streamlit dashboard is included for visualizing recent attacks.

## Features

- Custom Suricata signatures for scans, suspicious DNS, malware test traffic, and clear-text credentials.
- Continuous, restart-safe monitoring of Suricata `eve.json` alerts.
- Persistent event store (`data/ids.db`) and audit log (`logs/response-actions.jsonl`).
- Response modes: `log` (default), `quarantine`, or opt-in Windows firewall blocking.
- Optional dashboard with alert counts, severity split, source IPs, and a recent-alert table.

## Quick start (Windows / PowerShell)

1. Install [Suricata](https://suricata.io/download/) and ensure `suricata.exe` is on your `PATH`.
2. Create a virtual environment and install the optional dashboard dependency:

   ```powershell
   py -m venv .venv
   .\.venv\Scripts\Activate.ps1
   pip install -r requirements.txt
   ```

3. Edit `config/suricata.yaml` and set `HOME_NET` to your protected network.
4. Identify the capture interface. Suricata 8 on Windows does not provide the
   older `--list-live-devices` option, so list enabled adapters in PowerShell:

   ```powershell
   Get-NetAdapter | Where-Object Status -eq Up | Format-Table -AutoSize Name, InterfaceDescription, ifIndex
   ```

5. Validate the configuration, then start detection. Replace `Wi-Fi` with the
   adapter **Name** from the preceding command. Run PowerShell as Administrator
   if packet capture is denied, and make sure Npcap is installed.

   ```powershell
   suricata -T -c config/suricata.yaml
   suricata -c config/suricata.yaml -i "Wi-Fi"
   ```

   Do not use `--af-packet` on Windows; it is a Linux capture mode. Suricata
   writes alerts to `logs/eve.json`.

6. In a second terminal, run the response monitor:

   ```powershell
   py -m ids.monitor --config config/ids.json
   ```

7. Optional dashboard:

   ```powershell
   streamlit run dashboard/app.py
   ```

## Response safety

`response_mode` is `quarantine` by default: high-severity source IPs are written to `data/quarantine.txt` for review, without modifying the host firewall. To enable Windows blocking, set `response_mode` to `windows_firewall` and `dry_run` to `false` in `config/ids.json`, then run the monitor from an elevated PowerShell. Only private, non-loopback addresses are eligible by default.

## Test the pipeline

Run the parser test:

```powershell
py -m unittest discover -s tests -v
```

You may replay a JSONL event file without Suricata using:

```powershell
Get-Content tests/fixtures/eve-alerts.jsonl | py -m ids.monitor --config config/ids.json --stdin
```
