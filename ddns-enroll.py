#!/usr/bin/python3
"""Forced SSH command on the DDNS Updater host. Requests arrive on stdin."""
import fcntl
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

CONFIG = Path("/opt/ddns-updater/data/config.json")
RESTART = ["/usr/bin/systemctl", "restart", "ddns-updater.service"]
PROTECTED_DOMAINS = tuple(n.strip().lower().rstrip(".") for n in os.getenv("ARC_PROTECTED_DOMAINS", "ad.example.test").split(",") if n.strip())
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


def replace_config(data):
    with tempfile.NamedTemporaryFile(dir=CONFIG.parent, delete=False) as stream:
        temp = Path(stream.name)
        try:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
            temp.replace(CONFIG)
        finally:
            temp.unlink(missing_ok=True)


def enroll(request):
    name = request["name"]
    zone = request.get("zone", name)
    zone_id = request.get("zone_id", "0" * 32)
    ttl, proxied = request.get("ttl", 1), request.get("proxied", False)
    if any(len(n) > 253 or "." not in n or not all(LABEL.fullmatch(p) for p in n.split("."))
           for n in (name, zone)):
        raise ValueError("Invalid hostname")
    if name != zone and not name.endswith("." + zone):
        raise ValueError("Hostname outside the selected zone")
    if any(name == n or name.endswith("." + n) for n in PROTECTED_DOMAINS):
        raise ValueError("Private AD namespace")
    if not re.fullmatch(r"[0-9a-fA-F]{32}", zone_id) or type(ttl) is not int or ttl < 1 or type(proxied) is not bool:
        raise ValueError("Invalid Cloudflare record details")
    with open("/run/ddns-editor-enroll.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        original = CONFIG.read_bytes()
        config = json.loads(original)
        settings = config["settings"]
        action = request.get("action", "enroll")
        if action not in ("enroll", "unenroll", "rename"):
            raise ValueError("Unsupported action")
        matching = [row for row in settings if row.get("provider") == "cloudflare"
                    and name in {d.strip().lower().rstrip(".") for d in row.get("domain", "").split(",")}]
        if action == "rename":
            new_name = request["new_name"].lower().rstrip(".")
            if (len(new_name) > 253 or not all(LABEL.fullmatch(p) for p in new_name.split("."))
                    or (new_name != zone and not new_name.endswith("." + zone))
                    or any(new_name == d or new_name.endswith("." + d) for d in PROTECTED_DOMAINS)):
                raise ValueError("Invalid replacement hostname")
            if len(matching) != 1 or matching[0].get("ip_version") != "ipv4":
                raise ValueError("Ambiguous enrollment")
            if any(new_name in {d.strip().lower().rstrip(".") for d in row.get("domain","").split(",")} for row in settings):
                raise ValueError("Replacement already tracked")
            row = matching[0]
            row["domain"] = ",".join(new_name if d.strip().lower().rstrip(".") == name else d for d in row["domain"].split(","))
        elif action == "unenroll":
            if not matching:
                return {"ok": True}
            if len(matching) != 1 or matching[0].get("ip_version") != "ipv4":
                raise ValueError("Ambiguous enrollment")
            row = matching[0]
            domains = [d for d in row["domain"].split(",") if d.strip().lower().rstrip(".") != name]
            if domains:
                row["domain"] = ",".join(domains)
            else:
                settings.remove(row)
        else:
            if matching:
                return {"ok": True, "existing": True}
            tokens = {row["token"] for row in settings if row.get("provider") == "cloudflare"
                      and row.get("token")}
            if len(tokens) != 1:
                raise ValueError("Expected one existing Cloudflare DDNS token")
            settings.append({"provider": "cloudflare", "domain": name, "zone_identifier": zone_id,
                             "ttl": ttl, "proxied": proxied, "ip_version": "ipv4", "token": tokens.pop()})
        replace_config((json.dumps(config, indent=2) + "\n").encode())
        try:
            subprocess.run(RESTART, check=True, timeout=20, capture_output=True)
        except (OSError, subprocess.SubprocessError):
            replace_config(original)
            subprocess.run(RESTART, check=True, timeout=20, capture_output=True)
            raise
        return {"ok": True}


if __name__ == "__main__":
    try:
        raw = sys.stdin.buffer.read(4097)
        if len(raw) > 4096:
            raise ValueError("Request too large")
        print(json.dumps(enroll(json.loads(raw))))
    except (ValueError, TypeError, KeyError, OSError, subprocess.SubprocessError):
        print('{"ok": false}')
        sys.exit(1)
