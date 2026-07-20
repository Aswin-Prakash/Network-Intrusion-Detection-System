"""Safe, auditable containment actions for IDS alerts."""
from __future__ import annotations

import ipaddress
import json
import subprocess
from datetime import datetime, timezone
from pathlib import Path


class Responder:
    def __init__(self, config: dict):
        self.config = config
        self.audit_path = Path(config["response_audit_log"])
        self.quarantine_path = Path(config["quarantine_file"])

    def respond(self, event: dict) -> None:
        alert = event["alert"]
        severity = int(alert.get("severity", 99))
        if severity > self.config["minimum_response_severity"]:
            return
        ip = event.get("src_ip")
        if not ip or not self._eligible_ip(ip):
            self._audit(event, "skipped", "source IP is not eligible for automated containment")
            return
        mode = self.config["response_mode"]
        if mode == "log":
            self._audit(event, "logged", "response mode is log")
        elif mode == "quarantine":
            self._quarantine(ip)
            self._audit(event, "quarantined", "IP added to review quarantine list")
        elif mode == "windows_firewall":
            self._firewall_block(ip, event)
        else:
            self._audit(event, "skipped", f"unknown response mode: {mode}")

    def _eligible_ip(self, value: str) -> bool:
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            return False
        return not (address.is_loopback or address.is_multicast or address.is_unspecified) and (
            address.is_private or self.config.get("allow_public_blocking", False)
        )

    def _quarantine(self, ip: str) -> None:
        self.quarantine_path.parent.mkdir(parents=True, exist_ok=True)
        existing = self.quarantine_path.read_text().splitlines() if self.quarantine_path.exists() else []
        if ip not in existing:
            with self.quarantine_path.open("a", encoding="utf-8") as handle:
                handle.write(ip + "\n")

    def _firewall_block(self, ip: str, event: dict) -> None:
        rule_name = f"IDS Block {ip}"
        command = ["netsh", "advfirewall", "firewall", "add", "rule", f"name={rule_name}", "dir=in", "action=block", f"remoteip={ip}"]
        if self.config.get("dry_run", True):
            self._audit(event, "would_block", " ".join(command))
            return
        result = subprocess.run(command, capture_output=True, text=True, check=False)
        self._audit(event, "blocked" if result.returncode == 0 else "block_failed", result.stdout.strip() or result.stderr.strip())

    def _audit(self, event: dict, action: str, detail: str) -> None:
        self.audit_path.parent.mkdir(parents=True, exist_ok=True)
        record = {"timestamp": datetime.now(timezone.utc).isoformat(), "action": action,
                  "detail": detail, "source_ip": event.get("src_ip"),
                  "signature": event["alert"].get("signature")}
        with self.audit_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record) + "\n")
