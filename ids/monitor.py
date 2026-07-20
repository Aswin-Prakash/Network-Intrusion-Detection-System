"""Continuously tail Suricata EVE JSON and process alert events."""
from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

from ids.responder import Responder
from ids.storage import connect, save_alert


def load_config(path: str) -> dict:
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def process_line(line: str, conn, responder: Responder) -> bool:
    try:
        event = json.loads(line)
    except json.JSONDecodeError:
        return False
    if event.get("event_type") != "alert" or "alert" not in event:
        return False
    if save_alert(conn, event):
        responder.respond(event)
        alert = event["alert"]
        print(f"[{event.get('timestamp')}] severity={alert.get('severity')} {event.get('src_ip')} -> {event.get('dest_ip')}: {alert.get('signature')}", flush=True)
        return True
    return False


def follow(path: Path, conn, responder: Responder, interval: float) -> None:
    """Process existing alerts once, then follow EVE JSON continuously.

    SQLite de-duplicates events, so this preserves alerts written before the
    monitor starts without repeating records or response actions on restart.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    path.touch(exist_ok=True)
    with path.open("r", encoding="utf-8") as handle:
        while True:
            line = handle.readline()
            if line:
                process_line(line, conn, responder)
            else:
                time.sleep(interval)
                # Resume at the beginning if Suricata truncates eve.json.
                if path.stat().st_size < handle.tell():
                    handle.seek(0)


def main() -> None:
    parser = argparse.ArgumentParser(description="Monitor Suricata EVE alerts and run IDS responses.")
    parser.add_argument("--config", default="config/ids.json")
    parser.add_argument("--stdin", action="store_true", help="Read JSONL events from standard input instead of following eve.json.")
    args = parser.parse_args()
    config = load_config(args.config)
    conn = connect(config["database"])
    responder = Responder(config)
    if args.stdin:
        import sys
        for line in sys.stdin:
            process_line(line, conn, responder)
    else:
        print(f"Monitoring {config['eve_log']} (Ctrl+C to stop)", flush=True)
        follow(Path(config["eve_log"]), conn, responder, float(config["poll_interval_seconds"]))


if __name__ == "__main__":
    main()
