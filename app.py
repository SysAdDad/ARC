import dns_records
import monitoring
import service_workflow
import oidc_auth
import login_branding
import tempfile
import onboarding
import csv
import providers
import hmac
import io
import ipaddress
import json
import os
import re
import subprocess
import sqlite3
import socket
import struct
import ssl
import http.client
from concurrent.futures import ThreadPoolExecutor
import time
import uuid
from threading import RLock
from datetime import datetime, timezone
from html.parser import HTMLParser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlencode, quote, urlsplit, parse_qs
from urllib.error import HTTPError
from urllib.request import Request, urlopen

DEMO = os.getenv("DEMO") == "1"
KEY = os.getenv("EDITOR_PASSWORD", "")
PIS = ("pihole01", "pihole02")
PROTECTED_DOMAINS = tuple(value.strip().lower().rstrip(".") for value in
                          os.getenv("ARC_PROTECTED_DOMAINS", "ad.example.test").split(",") if value.strip())
PROTECTED = {value.strip().lower().rstrip(".") for value in
             os.getenv("ARC_PROTECTED_NAMES", "").split(",") if value.strip()}
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")

DEMO_ZONES = ("example.test", "example.org")
DEMO_ROWS = {
    "pihole01": [("nas.example.test", "192.0.2.10", "A")],
    "pihole02": [("nas.example.test", "192.0.2.10", "A"),
                 ("experiment.example.test", "192.0.2.20", "A")],
    "cloudflare:example.test": [("www.example.test", "192.0.2.30", "A"),
                                ("offline.example.test", "192.0.2.31", "A")],
    "cloudflare:example.org": [(name, "192.0.2.40", "A") for name in sorted(PROTECTED)],
}
DEMO_LOCK = RLock()
REQUIRE_PASSWORD = True
CONFIRMATION_KEY = KEY or ("demo" if DEMO else "")
DEMO_DDNS = set(PROTECTED)
DEMO_DEFAULTS = {}
DEMO_PUBLIC_IP = "192.0.2.40"


LIVE_WRITE = not DEMO and os.getenv("LIVE_WRITE") == "1"
SETTINGS = Path("/state/password-required")


CONNECTIONS = Path("/state/connections.json")
CONNECTION_KEYS = ("CF_READ_TOKEN", "CF_ZONES", "PIHOLES", "PIHOLE01_URL", "PIHOLE01_PASSWORD", "PIHOLE02_URL", "PIHOLE02_PASSWORD")


def pi_records():
    if "PIHOLES" in os.environ:
        return json.loads(os.environ["PIHOLES"])
    return [{"id": target, "name": "pihole " + str(index + 1),
             "url": os.getenv(target.upper() + "_URL", "").rstrip("/"),
             "password": os.getenv(target.upper() + "_PASSWORD", "")}
            for index, target in enumerate(("pihole01", "pihole02"))
            if os.getenv(target.upper() + "_URL")]


def sync_pi_ids():
    global PIS
    PIS = tuple(key for key in ("pihole01", "pihole02") if key in DEMO_ROWS) if DEMO else tuple(row["id"] for row in pi_records())


def pi_settings(target):
    for row in pi_records():
        if row["id"] == target:
            return row
    raise ValueError("This Pi-hole connection is no longer configured. Refresh first.")


def connection_info():
    return {"zones": json.loads(os.getenv("CF_ZONES", "{}")),
            "token_configured": bool(os.getenv("CF_READ_TOKEN")),
            "piholes": {row["id"]: {"name": row["name"], "url": row["url"],
                         "password_configured": bool(row["password"])} for row in pi_records()}}


def save_connections(change):
    supplied = change.pop("password", "")
    if not isinstance(supplied, str) or not hmac.compare_digest(supplied.encode(), KEY.encode()):
        raise PermissionError("Administrator password confirmation failed.")
    with DEMO_LOCK:
        updates = {}
        token = change.get("CF_READ_TOKEN", "")
        if not isinstance(token, str) or any(c in token for c in ("\0", "\r", "\n")):
            raise ValueError("Invalid credential format.")
        if token:
            updates["CF_READ_TOKEN"] = token
        if "piholes" in change:
            entries = change["piholes"]
            if not isinstance(entries, list) or len(entries) > 32:
                raise ValueError("Enter up to 32 Pi-hole connections.")
            existing = {row["id"]: row for row in pi_records()}
            records, names, ids = [], set(), set()
            for index, entry in enumerate(entries):
                if not isinstance(entry, dict):
                    raise ValueError("Invalid Pi-hole connection.")
                url, secret = entry.get("url", "").strip().rstrip("/"), entry.get("password", "")
                if not url and not secret and not entry.get("id"):
                    continue
                ident = entry.get("id") or "pi_" + uuid.uuid4().hex
                if ident not in existing and entry.get("id"):
                    raise ValueError("Unknown Pi-hole connection. Refresh before saving.")
                name = entry.get("name", "").strip() or ("pihole" if len(entries) == 1 else "pihole " + str(index + 1))
                if len(name) > 80 or any(ord(c) < 32 for c in name) or name.casefold() in names or ident in ids:
                    raise ValueError("Give each Pi-hole a unique display name of up to 80 characters.")
                parsed = urlsplit(url)
                if parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.username is not None or parsed.query or parsed.fragment or parsed.path or parsed.password is not None:
                    raise ValueError("Use an HTTP(S) Pi-hole base URL without credentials or a path.")
                parsed.port
                old = existing.get(ident, {})
                if not secret and old.get("url") == url:
                    secret = old.get("password", "")
                if not isinstance(secret, str) or not secret or any(c in secret for c in ("\0", "\r", "\n")):
                    raise ValueError("Enter an app password for each new or changed Pi-hole URL.")
                names.add(name.casefold()); ids.add(ident)
                records.append(dict(id=ident, name=name, url=url, password=secret))
            updates["PIHOLES"] = json.dumps(records)
        if "zones" in change:
            zones = change["zones"]
            if not isinstance(zones, dict) or not all(isinstance(k, str) and isinstance(v, str) and re.fullmatch(r"[0-9a-fA-F]{32}", v)
                and "." in k and all(LABEL.fullmatch(label) for label in k.split(".")) for k,v in zones.items()) or len(set(v.lower() for v in zones.values())) != len(zones):
                raise ValueError("Enter unique Cloudflare domain names and 32-character Zone IDs.")
            updates["CF_ZONES"] = json.dumps(zones)
        old = {k: os.environ[k] for k in CONNECTION_KEYS if k in os.environ}
        try:
            os.environ.update(updates); sync_pi_ids()
            results = inventory()
            saved = change.get("save") is True and all("error" not in state for state in results.values())
            if saved:
                temp = CONNECTIONS.with_suffix(".tmp")
                with os.fdopen(os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as file:
                    json.dump({**old, **updates}, file)
                temp.replace(CONNECTIONS); old.update(updates)
            return {"verified": {k: "error" not in v for k,v in results.items()}, "saved": saved,
                    "checks": [{"name": pi_settings(k)["name"] if k in PIS else k.replace("cloudflare:", "Cloudflare · "),
                                "ok": "error" not in v, "detail": v.get("error", "Read access verified.")}
                               for k, v in results.items()]}
        finally:
            for key in updates:
                if key not in old: os.environ.pop(key, None)
            os.environ.update(old); sync_pi_ids()

sync_pi_ids()


def password_required():
    if oidc_auth.AUTH:
        return True
    return SETTINGS.read_text() != "off" if LIVE_WRITE and SETTINGS.exists() else REQUIRE_PASSWORD


class DdnsStatusParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.rows = []
        self.row = {}
        self.field = None
        self.parts = []

    def handle_starttag(self, tag, attrs):
        if tag == "tr":
            self.row = {}
        elif tag == "td":
            self.field = dict(attrs).get("data-label")
            self.parts = []

    def handle_data(self, data):
        if self.field:
            self.parts.append(data)

    def handle_endtag(self, tag):
        if tag == "td" and self.field:
            self.row[self.field] = " ".join("".join(self.parts).split())
            self.field = None
        elif tag == "tr" and self.row:
            self.rows.append(self.row)


DDNS_CONNECTION = Path("/state/ddns-connection.json")


def ddns_connection_info():
    config = {"status_url": os.getenv("DDNS_STATUS_URL", ""),
              "enrollment_host": os.getenv("DDNS_ENROLL_HOST", "")}
    if DDNS_CONNECTION.exists():
        config.update(json.loads(DDNS_CONNECTION.read_text()))
    config["key_present"] = Path("/state/ddns-enroll-key").is_file()
    config["trusted_host_present"] = Path("/state/ddns-known-hosts").is_file()
    config["helper_ready"] = bool(config["enrollment_host"]) and all(
        Path("/state", name).is_file() for name in ("ddns-enroll-key", "ddns-known-hosts"))
    return config


def ddns_connection_change(change):
    config = {key: change.get(key, "") for key in ("status_url", "enrollment_host")}
    if any(not isinstance(value, str) for value in config.values()):
        raise ValueError("DDNS connection fields must be text.")
    config = {key: value.strip() for key, value in config.items()}
    url = urlsplit(config["status_url"])
    if url.scheme not in ("http", "https") or not url.hostname or url.username is not None or url.password is not None or url.query or url.fragment:
        raise ValueError("Enter an HTTP(S) DDNS status URL without credentials, query parameters or a fragment.")
    url.port
    host = config["enrollment_host"]
    if host and (len(host) > 253 or not re.fullmatch(r"(?:[a-zA-Z0-9_][a-zA-Z0-9_.-]*@)?[a-zA-Z0-9][a-zA-Z0-9.-]*", host)):
        raise ValueError("Use a hostname or user@hostname for the enrollment host; SSH options are not accepted.")
    credentials = {}
    for field, filename, limit in (("private_key", "ddns-enroll-key", 16384), ("known_hosts", "ddns-known-hosts", 65536)):
        value = change.get(field, "")
        if not isinstance(value, str) or len(value.encode()) > limit:
            raise ValueError("Invalid DDNS credential file size or format.")
        if value: credentials[filename] = value
    if credentials:
        if not host: raise ValueError("Enter the restricted enrollment host before importing tracking credentials.")
        with tempfile.TemporaryDirectory(dir=DDNS_CONNECTION.parent) as directory:
            for filename, value in credentials.items():
                path = Path(directory, filename); path.write_text(value); path.chmod(0o600)
                args = ["ssh-keygen", "-y", "-P", "", "-f", str(path)] if filename == "ddns-enroll-key" else ["ssh-keygen", "-F", host.split('@')[-1], "-f", str(path)]
                try:
                    subprocess.run(args, capture_output=True, check=True, timeout=5)
                except (OSError, subprocess.SubprocessError):
                    raise ValueError("Use an unencrypted restricted SSH private key and a trusted-host file containing the enrollment host. Never upload your general-purpose administrator key.") from None
    result = ddns_status(config["status_url"])
    if result.get("error"):
        return {"ok": False, "saved": False, "error": result["error"]}
    saved = change.get("save") is True
    if saved:
        for filename, value in credentials.items():
            path = DDNS_CONNECTION.parent / filename
            temp_key = path.with_suffix('.tmp')
            with os.fdopen(os.open(temp_key, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as file: file.write(value)
            temp_key.replace(path)
        temp = DDNS_CONNECTION.with_suffix(".tmp")
        with os.fdopen(os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as file:
            json.dump(config, file)
        temp.replace(DDNS_CONNECTION)
    return {"ok": True, "saved": saved, "count": len(result["rows"]),
            "helper_ready": bool(host) and all(Path("/state", name).is_file() for name in ("ddns-enroll-key", "ddns-known-hosts"))}


def ddns_status(url=None):
    url = ddns_connection_info()["status_url"] if url is None else url
    if not url:
        return {"error": "DDNS Updater connection is not configured."}
    parser = DdnsStatusParser()
    try:
        with urlopen(url, timeout=4) as response:
            body = response.read(1024 * 1024 + 1)
        if len(body) > 1024 * 1024:
            raise ValueError("Status page exceeds size limit")
        parser.feed(body.decode())
        parser.close()
        rows = [{"name": row["Domain"].lower().rstrip("."), "provider": row["Provider"],
                 "version": row["IP Version"], "address": row["Current IP"],
                 "status": row["Update Status"]} for row in parser.rows]
        if not rows:
            raise ValueError("No status rows")
    except HTTPError as error:
        return {"error": "DDNS status returned HTTP " + str(error.code) + ". Check the URL and access permissions."}
    except (OSError, ValueError, KeyError):
        return {"error": "Could not read DDNS Updater status. Check the URL, network access and that this is a DDNS Updater status page."}
    return {"rows": rows}


def ddns_tracked_names(status):
    return {row["name"] for row in status.get("rows", [])
            if row["provider"].lower() == "cloudflare"}


def ddns_address(status):
    tracked = [row for row in status.get("rows", [])
               if row["provider"].lower() == "cloudflare" and row["version"] == "ipv4"]
    if not tracked or any(not row["status"].startswith(("Up to date", "Success")) for row in tracked):
        return None
    addresses = {row["address"] for row in tracked}
    if len(addresses) != 1:
        return None
    try:
        address = ipaddress.IPv4Address(addresses.pop())
    except ValueError:
        return None
    return str(address) if address.is_global and not address.is_multicast else None


DDNS_DEFAULT = Path("/state/ddns-auto-enroll")


def ddns_write_enabled():
    return LIVE_WRITE and ddns_connection_info()["helper_ready"]


def ddns_auto_enroll():
    return ddns_write_enabled() and (not DDNS_DEFAULT.exists() or DDNS_DEFAULT.read_text() == "on")


def enroll_cloudflare_record(zone, name):
    if not ddns_write_enabled():
        raise ValueError("DDNS enrollment connection is not configured.")
    zones = json.loads(os.getenv("CF_ZONES", "{}"))
    if zone not in zones or (name != zone and not name.endswith("." + zone)):
        raise ValueError("Choose a hostname in the selected Cloudflare zone.")
    base = "https://api.cloudflare.com/client/v4/zones/" + quote(zones[zone], safe="") + "/dns_records"
    data = request(base + "?" + urlencode({"type": "A", "name": name, "per_page": 100}),
                   {"Authorization": "Bearer " + os.environ["CF_READ_TOKEN"]})
    if not data["success"] or data["result_info"]["total_pages"] > 1:
        raise ValueError("Could not verify the Cloudflare A record.")
    records = [r for r in data["result"] if r["type"] == "A" and r["name"] == name]
    if len(records) != 1:
        raise ValueError("Enrollment requires exactly one Cloudflare A record for this name.")
    record = records[0]
    run_ddns_command({"name": name, "zone": zone, "zone_id": zones[zone],
                      "ttl": record["ttl"], "proxied": record["proxied"]})
    # Updater restarts before its status page lists the new record. Allow that startup window.
    deadline = time.monotonic() + 12
    while True:
        status = ddns_status()
        matching = [row for row in status.get("rows", []) if row["name"] == name and row["provider"].lower() == "cloudflare"]
        if any(row["status"].startswith(("Up to date", "Success")) for row in matching):
            return {"ok": True, "verified": True}
        if any(row["status"].startswith("Failure") for row in matching):
            return {"ok": False, "verified": False, "error": "DDNS Updater reports an update failure. Check its Cloudflare token scope and record status."}
        if time.monotonic() >= deadline: break
        time.sleep(0.5)
    return {"ok": True, "verified": False, "pending": True}


def run_ddns_command(change):
    if not ddns_write_enabled():
        raise ValueError("DDNS connection is not configured.")
    args = ["ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
            "-o", "IdentitiesOnly=yes", "-o", "ConnectTimeout=5",
            "-o", "UserKnownHostsFile=/state/ddns-known-hosts",
            "-i", "/state/ddns-enroll-key", "--", ddns_connection_info()["enrollment_host"]]
    try:
        response = subprocess.run(args, input=json.dumps(change),
            capture_output=True, text=True, check=True, timeout=50)
        if json.loads(response.stdout).get("ok") is not True:
            raise ValueError("Updater rejected enrollment.")
    except (OSError, subprocess.SubprocessError, ValueError):
        raise ValueError("DDNS configuration change failed. Check the updater before retrying.") from None


def remove_ddns(name):
    status = ddns_status()
    if status.get("error"):
        raise ValueError(status["error"])
    if name not in ddns_tracked_names(status):
        raise ValueError("Refresh the DDNS list before retrying.")
    run_ddns_command({"action": "unenroll", "name": name})
    deadline = time.monotonic() + 12
    while True:
        status = ddns_status()
        if not status.get("error") and name not in ddns_tracked_names(status):
            return {"ok": True, "verified": True}
        if time.monotonic() >= deadline: break
        time.sleep(0.5)
    return {"ok": True, "verified": False, "pending": True}


def live_change(change):
    target, action = change["destination"], change["action"]
    name = change["name"].lower().rstrip(".")
    address = change["expected"] if action == "delete" else change["address"]
    if action not in ("add", "edit", "delete"):
        raise ValueError("Invalid action.")
    if any(name == zone or name.endswith("." + zone) for zone in PROTECTED_DOMAINS):
        raise ValueError("Active Directory records are outside this editor.")
    original = change.get("original_name", name)
    if not isinstance(original, str) or any(original.lower().rstrip(".") == zone or original.lower().rstrip(".").endswith("." + zone)
            for zone in PROTECTED_DOMAINS):
        raise ValueError("Active Directory records are outside this editor.")
    if target in PIS and action == "edit" and change.get("original_name", name) != name:
        return rename_local_record(change)
    if target in PIS:
        return pihole_change(target, name, action, address, change.get("expected"))
    zones = json.loads(os.getenv("CF_ZONES", "{}"))
    if not target.startswith("cloudflare:") or target[11:] not in zones:
        raise ValueError("This beta enables Cloudflare writes only.")
    if change.get("publish") is True:
        if action != "add":
            raise ValueError("Publishing can only create new records.")
        ip = ipaddress.IPv4Address(address)
        if not ip.is_global or ip.is_multicast:
            raise ValueError("Enter a public IPv4 address.")
    proxy = change.get("proxy")
    if proxy is not None:
        if action != "add" or not npm_configured() or not ddns_write_enabled():
            raise ValueError("Creating a proxy route requires the live NPM and DDNS connections.")
        validate_npm_upstream(proxy)
        routes = npm_routes()
        if routes.get("error"):
            raise ValueError(routes["error"])
        if any(name in route["names"] for route in routes["rows"]):
            raise ValueError("That hostname already has a proxy route. Clear the proxy option to create DNS only.")
        public_ip = ipaddress.IPv4Address(address)
        if not public_ip.is_global or public_ip.is_multicast:
            raise ValueError("Enter a public IPv4 address for the Cloudflare record.")
    zone = target[11:]
    base = "https://api.cloudflare.com/client/v4/zones/" + quote(zones[zone], safe="") + "/dns_records"
    headers = {"Authorization": "Bearer " + os.environ["CF_READ_TOKEN"]}
    original_name = change.get("original_name", name).lower().rstrip(".") if action == "edit" else name
    payload = request(base + "?" + urlencode({"name": original_name, "per_page": 100}), headers)
    if not payload["success"] or payload["result_info"]["total_pages"] > 1:
        raise ValueError("Unable to verify existing records.")
    matching = [r for r in payload["result"] if r["name"].lower() == original_name]
    csv_buffer = io.StringIO()
    writer = csv.writer(csv_buffer)
    writer.writerow(["destination", "name", "type", "address"])
    writer.writerow([target, name, "A", address])
    status = ddns_status()
    if ddns_write_enabled() and status.get("error"):
        raise ValueError("DDNS status unavailable. Refresh before changing the Cloudflare record.")
    protected = PROTECTED if status.get("error") else ddns_tracked_names(status)
    kind = change.get("type", "A")
    if action == "delete":
        if kind in ("A", "AAAA") and name in protected:
            raise ValueError("Stop tracking this hostname in DDNS Updater before deleting its address record.")
        records = [r for r in matching if r["type"] == kind and r["content"] == address]
        if len(records) != 1:
            raise ValueError("Record changed or matches multiple entries. Refresh first.")
        deleted = request(base + "/" + quote(records[0]["id"], safe=""), headers, method="DELETE")
        if deleted.get("success") is not True:
            raise ValueError("Cloudflare rejected the deletion.")
        return {"ok": True}
    if action == "edit":
        records = [record for record in matching if record["type"] == "A"]
        if len(records) != 1 or records[0]["content"] != change["expected"]:
            raise ValueError("The original record changed. Refresh before editing.")
        if len(name) > 253 or not all(LABEL.fullmatch(label) for label in name.split(".")) or (name != zone and not name.endswith("." + zone)):
            raise ValueError("Enter a hostname in the selected Cloudflare zone.")
        address = str(ipaddress.IPv4Address(address))
        if name != original_name:
            lookup = request(base + "?" + urlencode({"name": name, "per_page": 100}), headers)
            if not lookup.get("success") or lookup["result"]:
                raise ValueError("The new Cloudflare hostname already exists or could not be checked.")
        tracked = original_name in protected
        if tracked:
            public_ip = ddns_address(status)
            if not public_ip or address != public_ip:
                raise ValueError("This DDNS-managed record must use the current DDNS public IPv4.")
        record_url = base + "/" + quote(records[0]["id"], safe="")
        result = request(record_url, headers, {"name":name,"content":address}, method="PATCH")
        if result.get("success") is not True:
            raise ValueError("Cloudflare did not confirm the edit.")
        if tracked and name != original_name:
            try:
                run_ddns_command({"action":"rename","name":original_name,"new_name":name,"zone":zone,"zone_id":zones[zone]})
            except ValueError:
                try:
                    restored = request(record_url, headers, {"name":original_name,"content":records[0]["content"]}, method="PATCH")
                    if restored.get("success") is not True:
                        raise OSError("Restore not confirmed")
                except OSError:
                    raise ValueError("DDNS rename and Cloudflare restoration were not confirmed. Review both services before retrying.") from None
                raise ValueError("DDNS rename failed. Cloudflare was restored. Refresh before retrying.") from None
        return {"ok": True}
    row, = preview(csv_buffer.getvalue(), {target: {"rows": [(name,r["content"],r["type"]) for r in matching]}}, protected)
    if row["reason"]:
        raise ValueError(row["reason"])
    records = [r for r in matching if r["type"] == "A"]
    if action == "add":
        if records:
            raise ValueError("Record already exists. Refresh first.")
        result = request(base, headers, {"type":"A","name":name,"content":row["address"],"ttl":1,"proxied":False})
    else:
        if len(records) != 1 or records[0]["content"] != change["expected"]:
            raise ValueError("Record changed or has multiple addresses. Refresh first.")
        url = base + "/" + quote(records[0]["id"], safe="")
        result = request(url, headers, {"content":row["address"]}, method="PATCH")
    if not result["success"]:
        raise ValueError("Cloudflare rejected the change.")
    outcome = {"ok": True}
    if action == "add" and (change.get("enroll") is True or proxy is not None):
        try:
            outcome.update(enroll_cloudflare_record(zone, name))
        except (OSError, ValueError, KeyError):
            outcome.update(verified=False, enrollment_failed=True)
    if proxy is not None:
        try:
            npm_save_route({**proxy, "action": "create", "names": name})
            outcome["proxy_created"] = True
        except (OSError, ValueError, KeyError):
            outcome["proxy_created"] = False
    return outcome


def request(url, headers=None, data=None, method=None, timeout=8):
    req = Request(url, json.dumps(data).encode() if data is not None else None,
                  {"Content-Type": "application/json", **(headers or {})}, method=method)
    with urlopen(req, timeout=timeout) as response:
        body = response.read()
    return json.loads(body) if body else {}


def pihole(target):
    base = pi_settings(target)["url"]
    sid = request(base + "/api/auth", data={"password": pi_settings(target)["password"]})["session"]["sid"]
    headers = {"X-FTL-SID": sid}
    try:
        hosts = request(base + "/api/config/dns/hosts", headers)["config"]["dns"]["hosts"]
        rows = []
        for host in hosts:
            parts = host.split("#", 1)[0].split()
            if not parts:
                continue
            address, *names = parts
            if ipaddress.ip_address(address).version == 4:
                rows.extend((name.rstrip(".").lower(), address) for name in names)
        return rows
    finally:
        try:
            request(base + "/api/auth", headers, method="DELETE")
        except Exception:
            pass


def rename_local_record(change):
    target = change["destination"]
    if target not in PIS:
        raise ValueError("Cloudflare hostname changes require the managed-record workflow.")
    old, new = change["original_name"], change["name"].lower().rstrip(".")
    if any(new == zone or new.endswith("." + zone) for zone in PROTECTED_DOMAINS):
        raise ValueError("Active Directory records are outside this editor.")
    current = pihole(target)
    if [(name, address) for name, address in current if name == old] != [(old, change["expected"])]:
        raise ValueError("The original record changed. Refresh before retrying.")
    if any(name == new for name, _ in current):
        raise ValueError("The destination hostname already exists.")
    pihole_change(target, new, "add", change["address"], None)
    try:
        pihole_change(target, old, "delete", change["expected"], change["expected"])
    except (OSError, ValueError):
        pihole_change(target, new, "delete", change["address"], change["address"])
        raise
    return {"ok": True}


def pihole_change(target, name, action, address, expected):
    if len(name) > 253 or "." not in name or not all(LABEL.fullmatch(label) for label in name.split(".")):
        raise ValueError("Enter a fully qualified hostname.")
    address = str(ipaddress.IPv4Address(address))
    base = pi_settings(target)["url"]
    sid = request(base + "/api/auth", data={"password": pi_settings(target)["password"]})["session"]["sid"]
    headers = {"X-FTL-SID": sid}
    endpoint = base + "/api/config/dns/hosts"

    def hosts():
        return request(endpoint, headers)["config"]["dns"]["hosts"]

    def item_url(value):
        return endpoint + "/" + quote(value, safe="")

    try:
        current = hosts()
        matching = []
        for line in current:
            parts = line.split("#", 1)[0].split()
            if name in [label.rstrip(".").lower() for label in parts[1:]]:
                matching.append((line, parts))
        if action == "add":
            if matching:
                if len(matching) == 1 and matching[0][1][0] == address:
                    return {"ok": True, "unchanged": True}
                raise ValueError("This hostname already has a local record. Review it before editing.")
            new = address + " " + name
            request(item_url(new), headers, method="PUT")
            if new not in hosts():
                raise ValueError("Pi-hole did not confirm the record. Refresh before retrying.")
            return {"ok": True}
        expected_ip = address if action == "delete" else expected
        if len(matching) != 1 or len(matching[0][1]) != 2 or matching[0][1][0] != expected_ip:
            raise ValueError("Record changed or shares an entry with another name. Review it in Pi-hole.")
        old = matching[0][0]
        if action == "delete":
            request(item_url(old), headers, method="DELETE")
            if old in hosts():
                raise ValueError("Pi-hole still reports the record. Refresh before retrying.")
            return {"ok": True}
        if address == expected_ip:
            return {"ok": True, "unchanged": True}
        new = re.sub(r"^(\s*)\S+", lambda match: match[1] + address, old, count=1)
        request(item_url(new), headers, method="PUT")
        try:
            request(item_url(old), headers, method="DELETE")
        except OSError:
            current = hosts()
            if old in current and new in current:
                request(item_url(new), headers, method="DELETE")
                raise ValueError("Pi-hole rejected the replacement. The original record was preserved.") from None
            if old in current or new not in current:
                raise ValueError("Pi-hole did not confirm the edit. Refresh before retrying.") from None
        current = hosts()
        if old in current or new not in current:
            raise ValueError("Pi-hole did not confirm the edit. Refresh before retrying.")
        return {"ok": True}
    finally:
        try:
            request(base + "/api/auth", headers, method="DELETE")
        except OSError:
            pass


def create_internal_hostname(change):
    targets = change["targets"]
    if not isinstance(targets, list) or not targets or any(target not in PIS for target in targets):
        raise ValueError("Select at least one Pi-hole.")
    name = change["name"].strip().lower().rstrip(".")
    if any(name == zone or name.endswith("." + zone) for zone in PROTECTED_DOMAINS):
        raise ValueError("Active Directory records are outside this editor.")
    address = change["address"]
    results = {}
    for target in dict.fromkeys(targets):
        try:
            outcome = pihole_change(target, name, "add", address, None)
            results[target] = "Already configured" if outcome.get("unchanged") else "Created"
        except ValueError as exc:
            results[target] = str(exc)
        except (OSError, KeyError):
            results[target] = "Pi-hole did not confirm the record. Refresh before retrying."
    return {"results": results}


NPM_SETTINGS = Path("/state/npm-service-account.json")


def npm_settings():
    if NPM_SETTINGS.exists():
        return json.loads(NPM_SETTINGS.read_text())
    return {key: os.getenv("NPM_" + key.upper(), "") for key in ("url", "identity", "password")}


def npm_account_info():
    settings = npm_settings()
    return {"configured": npm_configured(), "url": settings.get("url", ""),
            "identity": settings.get("identity", "")}


def npm_account_change(change):
    action = change["action"]
    if action == "disconnect":
        settings = {}
    elif action in ("test", "save"):
        old = npm_settings()
        url, identity = change["url"].strip().rstrip("/"), change["identity"].strip()
        parsed = urlsplit(url)
        if (parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.netloc != parsed.netloc.strip()
                or parsed.username is not None or parsed.path or parsed.query or parsed.fragment):
            raise ValueError("Enter the NPM management base URL without credentials or a path.")
        secret = change.get("secret", "")
        if not secret and url == old.get("url") and identity == old.get("identity"):
            secret = old.get("password", "")
        if not identity or not secret:
            raise ValueError("Enter the NPM service account email and password.")
        settings = {"url": url, "identity": identity, "password": secret}
        try:
            routes = request(url + "/api/nginx/proxy-hosts", npm_headers(settings))
        except OSError:
            raise ValueError("NPM rejected the sign-in or proxy-host inventory request.") from None
        if not isinstance(routes, list):
            raise ValueError("NPM did not return a proxy-host inventory.")
        if action == "test":
            return {"verified": True, "count": len(routes)}
    else:
        raise ValueError("Unknown NPM account action.")
    temp = NPM_SETTINGS.with_suffix(".tmp")
    with os.fdopen(os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as file:
        json.dump(settings, file)
    temp.replace(NPM_SETTINGS)
    return {"saved": True, **npm_account_info()}


def npm_api():
    return npm_settings()["url"] + "/api/nginx/proxy-hosts"


def npm_headers(settings=None):
    settings = npm_settings() if settings is None else settings
    token = request(settings["url"] + "/api/tokens", data={
        "identity": settings["identity"], "secret": settings["password"]}).get("token")
    if not token:
        raise ValueError("NPM did not issue a token for this service account.")
    headers = {"Authorization": "Bearer " + token}
    account = request(settings["url"] + "/api/users/me", headers)
    roles = account.get("roles")
    if not isinstance(roles, list):
        raise ValueError("Could not verify the NPM service account role.")
    if "admin" in roles:
        raise ValueError("Use a dedicated non-admin NPM account. Owner and admin accounts are rejected.")
    return headers


def npm_configured():
    settings = npm_settings()
    return all(settings.get(key) for key in ("url", "identity", "password"))


def npm_routes():
    if not npm_configured():
        return {"error": "Live Nginx Proxy Manager connection is not configured."}
    try:
        return {"rows": [dict(id=row["id"], names=row["domain_names"], revision=row["modified_on"],
                              scheme=row["forward_scheme"], host=row["forward_host"], port=row["forward_port"],
                              upstream=f'{row["forward_scheme"]}://{row["forward_host"]}:{row["forward_port"]}',
                              restricted=bool(row["access_list_id"]), tls=bool(row["certificate_id"]), enabled=row.get("enabled",True),
                              online=row.get("meta",{}).get("nginx_online",True), certificate_id=row.get("certificate_id",0),
                              blocked_paths=re.findall(r'location\s*=\s*(/[A-Za-z0-9_~./-]+)\s*\{\s*return\s+403\s*;\s*\}',row.get("advanced_config", "")))
                         for row in request(npm_api(), npm_headers())]}
    except (OSError, KeyError, ValueError, TypeError):
        return {"error": "Nginx Proxy Manager inventory unavailable."}


def certificate_covers(pattern, name):
    pattern, name = pattern.lower().rstrip("."), name.lower().rstrip(".")
    return pattern == name or (pattern.startswith("*.") and
                               name.partition(".")[2] == pattern[2:])


def eligible_certificates(rows, names):
    result = []
    for row in rows:
        try:
            expires = datetime.fromisoformat(row["expires_on"].replace("Z", "+00:00"))
            if expires.tzinfo is None:
                expires = expires.replace(tzinfo=timezone.utc)
        except (ValueError, TypeError, KeyError, AttributeError):
            continue
        if expires > datetime.now(timezone.utc) and all(
            any(certificate_covers(pattern, name) for pattern in row["domain_names"]) for name in names
        ):
            result.append({"id": row["id"], "name": row["nice_name"], "expires": row["expires_on"]})
    return result


def issue_npm_certificate(certificates, headers, names):
    try:
        issued = request(certificates, headers, {
            "provider": "letsencrypt", "domain_names": names, "meta": {"dns_challenge": False}
        }, method="POST", timeout=120)
    except HTTPError as exc:
        if exc.code in (401, 403):
            raise ValueError("NPM denied certificate issuance. Check the service account's Certificates permissions.") from None
        raise ValueError("NPM did not issue the certificate. HTTP validation must reach this NPM server from the public internet on port 80. Check public DNS, firewall/NAT and NPM's issuance log before retrying. No proxy route was created by this request.") from None
    except OSError:
        raise ValueError("Certificate issuance was not confirmed. Check NPM's certificate list and issuance log before retrying.") from None
    if not eligible_certificates([issued], names):
        raise ValueError("NPM did not confirm issuance. Reload certificates before retrying.")
    return issued


def npm_certificate(change):
    if not npm_configured() or type(change["id"]) is not int or change["id"] < 1:
        raise ValueError("Choose a proxy host with a connected NPM account.")
    action = change["action"]
    headers = npm_headers()
    endpoint = npm_api() + "/" + str(change["id"])
    certificates = npm_settings()["url"] + "/api/nginx/certificates"
    try:
        route = request(endpoint, headers)
        names = route["domain_names"]
        if not names or names != change["names"] or route["modified_on"] != change["revision"]:
            raise ValueError("The proxy host changed. Refresh before managing its certificate.")
        choices = eligible_certificates(request(certificates, headers), names)
        if action == "list":
            return {"choices": choices, "current": route.get("certificate_id")}
        if action == "issue":
            if choices:
                raise ValueError("A current certificate already covers this route. Assign it instead.")
            if any(len(name) > 253 or "." not in name or not all(LABEL.fullmatch(label) for label in name.split("."))
                   or any(name == zone or name.endswith("." + zone)
                          for zone in PROTECTED_DOMAINS) for name in names):
                raise ValueError("HTTP validation requires explicit public hostnames.")
            issued = issue_npm_certificate(certificates, headers, names)
            if not eligible_certificates([issued], names):
                raise ValueError("NPM did not confirm issuance. Reload certificates before retrying.")
            return {"issued": True}
        if action == "assign":
            certificate_id = change["certificate_id"]
            if type(certificate_id) is not int or certificate_id not in {item["id"] for item in choices}:
                raise ValueError("Choose an unexpired certificate that covers every route hostname.")
            result = request(endpoint, headers, {"certificate_id": certificate_id}, method="PUT")
            if not isinstance(result, dict) or result.get("certificate_id") != certificate_id:
                raise ValueError("NPM did not confirm assignment. Refresh before retrying.")
            if result.get("meta", {}).get("nginx_online") is False:
                raise ValueError("NPM saved the certificate, but the proxy host reports an Nginx configuration error.")
            return {"assigned": True}
        raise ValueError("Unknown certificate action.")
    except HTTPError as exc:
        if exc.code in (401, 403):
            raise ValueError("NPM denied this action. Check Certificates and Proxy Hosts permissions.") from None
        if action == "issue":
            raise ValueError("NPM did not issue the certificate. Check public DNS, port 80, and NPM’s issuance log before retrying.") from None
        raise ValueError("NPM rejected the certificate request. Refresh the proxy host before retrying.") from None
    except OSError:
        raise ValueError("NPM did not confirm the result. Refresh before retrying.") from None


def validate_npm_upstream(change):
    scheme, host, port = change["scheme"], change["host"].strip().lower(), change["port"]
    if scheme not in ("http", "https") or type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("Choose HTTP or HTTPS and enter a port from 1 to 65535.")
    if re.fullmatch(r"[0-9.]+", host):
        try:
            ipaddress.IPv4Address(host)
        except ValueError:
            raise ValueError("Enter a valid upstream IPv4 address.") from None
    if len(host) > 253 or not all(LABEL.fullmatch(label) for label in host.split(".")):
        raise ValueError("Enter an IPv4 address or upstream hostname without a URL path.")
    proxy_host = urlsplit(npm_settings().get("url", "")).hostname
    if proxy_host and host == proxy_host.lower() and port in (80, 443):
        raise ValueError("This upstream points back to NPM's proxy listener. Enter the actual backend address and port.")
    return {"forward_scheme": scheme, "forward_host": host, "forward_port": port}


def npm_options():
    headers = npm_headers()
    base = npm_settings()["url"] + "/api/nginx/"
    result = {"connection_url": npm_settings()["url"]}
    for key, endpoint in (("certificates", "certificates"), ("access_lists", "access-lists")):
        try:
            rows = request(base + endpoint, headers)
            if key == "certificates":
                result[key] = [{k: row.get(k) for k in ("id", "nice_name", "domain_names", "expires_on")}
                               for row in rows]
            else:
                result[key] = [{"id": row["id"], "name": row["name"]} for row in rows]
        except (OSError, KeyError, TypeError, ValueError):
            result[key] = []
            result[key + "_error"] = "NPM could not list " + key.replace("_", " ") + ". Check service account permissions."
    return result


def npm_save_route(change):
    if not npm_configured():
        raise ValueError("Connect an NPM service account first.")
    action = change["action"]
    data = validate_npm_upstream(change)
    endpoint, headers = npm_api(), npm_headers()
    if action == "create":
        names = [name.strip().lower().rstrip(".") for name in change["names"].split(",")]
        if len(set(names)) != len(names) or any(
            len(name) > 253 or "." not in name or not all(LABEL.fullmatch(label) for label in name.split("."))
            for name in names
        ):
            raise ValueError("Enter unique, fully qualified hostnames.")
        if any(name == zone or name.endswith("." + zone) for name in names
               for zone in PROTECTED_DOMAINS):
            raise ValueError("Active Directory hostnames are outside this editor.")
        data["domain_names"] = names
        routes = request(endpoint, headers)
        if any(set(names).intersection(row["domain_names"]) for row in routes):
            raise ValueError("A proxy route already uses this hostname. Refresh the inventory.")
        if change.get("generated"):
            access = change.get("access_list_id")
            if type(access) is not int or access < 0:
                raise ValueError("Choose public access or an existing access list.")
            if access and access not in {row["id"] for row in request(npm_settings()["url"] + "/api/nginx/access-lists", headers)}:
                raise ValueError("The selected access list is unavailable.")
            data["access_list_id"] = access
            mode = change.get("certificate_mode")
            cert_url = npm_settings()["url"] + "/api/nginx/certificates"
            if mode in ("existing", "issue"):
                choices = eligible_certificates(request(cert_url, headers), names)
                if mode == "existing":
                    cert_id = change.get("certificate_id")
                    if type(cert_id) is not int or cert_id not in {row["id"] for row in choices}:
                        raise ValueError("Choose an unexpired certificate covering this hostname.")
                else:
                    if choices:
                        raise ValueError("A matching certificate already exists. Select it instead.")
                    issued = issue_npm_certificate(cert_url, headers, names)
                    if not eligible_certificates([issued], names):
                        raise ValueError("Certificate issuance was not confirmed. Check NPM before retrying.")
                    cert_id = issued["id"]
                data["certificate_id"] = cert_id
            elif mode != "none":
                raise ValueError("Choose a certificate option.")
        if change.get("generated"):
            data.update(ssl_forced=bool(data.get("certificate_id")), allow_websocket_upgrade=change.get("websocket", True) is True)
        if change.get("stage_disabled") is True: data["enabled"] = False
        result = request(endpoint, headers, data, method="POST")
    elif action == "edit":
        if type(change["id"]) is not int or change["id"] < 1:
            raise ValueError("Choose a proxy host to edit.")
        endpoint += "/" + str(change["id"])
        route = request(endpoint, headers)
        if route["modified_on"] != change["revision"] or route["domain_names"] != change["names"]:
            raise ValueError("Proxy host changed. Refresh the inventory before editing.")
        if "new_names" in change:
            names = [name.strip().lower().rstrip(".") for name in change["new_names"].split(",")]
            if not names or len(set(names)) != len(names) or any(
                len(name) > 253 or "." not in name or not all(LABEL.fullmatch(label) for label in name.split("."))
                or any(name == zone or name.endswith("." + zone) for zone in PROTECTED_DOMAINS)
                for name in names
            ):
                raise ValueError("Enter unique, fully qualified hostnames.")
            if route.get("certificate_id") and names != route["domain_names"]:
                cert = request(npm_settings()["url"] + "/api/nginx/certificates/" + str(route["certificate_id"]), headers)
                if not eligible_certificates([cert], names):
                    raise ValueError("The assigned TLS certificate does not cover the proposed hostnames.")
            data["domain_names"] = names
        result = request(endpoint, headers, data, method="PUT")
    else:
        raise ValueError("Unknown proxy host action.")
    if not isinstance(result, dict) or not result.get("id"):
        raise ValueError("NPM did not confirm the save. Refresh before retrying.")
    if result.get("meta", {}).get("nginx_online") is False:
        raise ValueError("Route saved but Nginx reports a configuration error. Refresh before retrying.")
    return {"ok": True}


def npm_delete(change):
    if not npm_configured() or type(change["id"]) is not int or change["id"] < 1:
        raise ValueError("Nginx Proxy Manager route unavailable.")
    endpoint = npm_api() + "/" + str(change["id"])
    headers = npm_headers()
    route = request(endpoint, headers)
    if route["domain_names"] != change["names"] or route["modified_on"] != change["revision"]:
        raise ValueError("Proxy host changed. Refresh the inventory before deleting.")
    if request(endpoint, headers, method="DELETE") is not True:
        raise ValueError("Nginx Proxy Manager did not confirm deletion.")
    return {"ok": True}


CF_MONITOR_CACHE = {}

def cloudflare(zone_id):
    headers = {"Authorization": "Bearer " + os.environ["CF_READ_TOKEN"]}
    page = 1
    while True:
        url = "https://api.cloudflare.com/client/v4/zones/" + quote(zone_id, safe="") + "/dns_records?"
        payload = request(url + urlencode({"page": page, "per_page": 100}), headers)
        if not payload["success"]:
            raise ValueError("Cloudflare inventory failed")
        for item in payload["result"]:
            CF_MONITOR_CACHE[(zone_id,item["name"].lower(),item["type"])] = {"proxied":bool(item.get("proxied")), "expected":str(item.get("priority", ""))+" "+item["content"] if item["type"]=="MX" else item["content"]}
            yield item["name"].lower(), item["content"], item["type"]
        if page >= payload["result_info"]["total_pages"]:
            return
        page += 1


def pihole_dns_records(ident):
    return dns_records.pihole_records(globals(),ident)


def inventory():
    zones = dict.fromkeys(DEMO_ZONES) if DEMO else json.loads(os.getenv("CF_ZONES", "{}"))
    result = {}
    for target in (*PIS, *("cloudflare:" + zone for zone in zones)):
        try:
            if DEMO:
                rows = list(DEMO_ROWS[target])
            elif target in PIS:
                rows = [(name, ip, "A") for name, ip in pihole(target)]
            else:
                rows = list(cloudflare(zones[target.split(":", 1)[1]]))
            result[target] = {"rows": rows}
        except HTTPError as error:
            result[target] = {"error": "HTTP " + str(error.code) + ". Check credentials and service permissions."}
        except (TimeoutError, socket.timeout):
            result[target] = {"error": "Connection timed out. Check the address and network access."}
        except Exception:
            result[target] = {"error": "Could not read records. Check the service URL, credentials and network access."}
    return result


def dns_addresses(name, resolver):
    """Query the selected resolver directly; do not change system DNS."""
    query_id = os.urandom(2)
    question = b"".join(bytes([len(label)]) + label.encode("ascii") for label in name.split(".")) + b"\0\0\1\0\1"
    packet = query_id + struct.pack("!5H", 0x100, 1, 0, 0, 0) + question
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(3)
        sock.connect((resolver, 53))
        sock.send(packet)
        data = sock.recv(65535)
    if len(data) < 12 or data[:2] != query_id:
        raise ValueError("DNS response could not be verified.")
    flags, questions, answers = struct.unpack_from("!3H", data, 2)
    if flags & 0x200:
        raise ValueError("Truncated DNS answer. Review this record using a DNS diagnostic tool.")
    if not flags & 0x8000 or flags & 15 not in (0, 3):
        raise ValueError("Resolver returned a DNS error.")
    def skip_name(offset):
        while offset < len(data):
            length = data[offset]
            if length & 0xC0 == 0xC0:
                if offset + 1 >= len(data): break
                return offset + 2
            if length & 0xC0 or length > 63: break
            offset += 1
            if not length: return offset
            offset += length
        raise ValueError("Incomplete DNS response.")
    offset, values = 12, []
    for _ in range(questions):
        offset = skip_name(offset) + 4
    for _ in range(answers):
        offset = skip_name(offset)
        kind, cls, ttl, length = struct.unpack_from("!HHIH", data, offset)
        offset += 10
        if offset + length > len(data): raise ValueError("Incomplete DNS answer.")
        if kind == 1 and cls == 1 and length == 4:
            values.append(socket.inet_ntoa(data[offset:offset+4]))
        offset += length
    return sorted(set(values))


def check_records(change):
    items = change.get("items")
    if not isinstance(items, list) or not 1 <= len(items) <= 100:
        raise ValueError("Select between 1 and 100 records to check.")
    with DEMO_LOCK:
        sources = inventory()
    validated = []
    for item in items:
        source, name, address = item["source"], item["name"], item["address"]
        kind = item.get("type", "A")
        if not isinstance(name, str) or not all(LABEL.fullmatch(label) for label in name.split(".")):
            raise ValueError("Checks require an explicit hostname.")
        if (name, address, kind) not in [tuple(row) for row in sources.get(source, {}).get("rows", [])]:
            raise ValueError("Record changed or is unavailable. Refresh before checking.")
        validated.append((source, name, address, kind))
    def run(item):
        source, name, address, kind = item
        outcome = dict(source=source, name=name, address=address, type=kind,
                       checked_at=datetime.now(timezone.utc).isoformat(), ok=None)
        try:
            if source in PIS:
                resolver = urlsplit(pi_settings(source)["url"]).hostname
                found = dns_addresses(name, resolver)
                outcome.update(ok=address in found, detail="Returned: " + (", ".join(found) or "no A answer"))
            elif kind in ("A", "AAAA", "CNAME"):
                connection = http.client.HTTPSConnection(name, timeout=4, context=ssl.create_default_context())
                try:
                    connection.request("HEAD", "/", headers={"User-Agent": "DNS-Editor-Health-Check"})
                    response = connection.getresponse()
                    if response.status in (405, 501):
                        connection.close()
                        connection = http.client.HTTPSConnection(name, timeout=4, context=ssl.create_default_context())
                        connection.request("GET", "/", headers={"User-Agent": "DNS-Editor-Health-Check"})
                        response = connection.getresponse()
                    outcome.update(ok=response.status < 500, detail="HTTPS from editor: HTTP " + str(response.status) + "; TLS verified")
                finally:
                    connection.close()
            else:
                outcome["detail"] = "HTTPS check does not apply to " + kind + " records."
        except (OSError, ValueError, struct.error, http.client.HTTPException):
            outcome.update(ok=False, detail="DNS or HTTPS check failed from the editor. Check DNS, connectivity and TLS.")
        return outcome
    with ThreadPoolExecutor(max_workers=6) as workers:
        return {"rows": list(workers.map(run, validated))}


def preview(raw, sources, protected=PROTECTED):
    reader = csv.DictReader(io.StringIO(raw.lstrip("\ufeff")), strict=True)
    if reader.fieldnames != ["destination", "name", "type", "address"]:
        raise ValueError("CSV header must be destination,name,type,address.")
    existing = {}
    for target, state in sources.items():
        for name, address, kind in state.get("rows", []):
            existing.setdefault((target, name), []).append((address, kind))
    rows, counts = [], {}
    for row in reader:
        target = (row.get("destination") or "").strip()
        aliases = [row["id"] for row in pi_records() if row["name"].casefold() == target.casefold()]
        if target not in sources and len(aliases) == 1: target = aliases[0]
        name = (row.get("name") or "").strip().lower().removesuffix(".")
        address = (row.get("address") or "").strip()
        key = (target, name)
        counts[key] = counts.get(key, 0) + 1
        reason = ""
        if None in row or not name or len(name) > 253 or not all(LABEL.fullmatch(x) for x in name.split(".")):
            reason = "Invalid hostname or column count"
        elif (row.get("type") or "").strip().upper() != "A":
            reason = "This release supports A records only"
        elif target not in sources or "error" in sources[target]:
            reason = "Destination inventory unavailable"
        elif any(name == domain or name.endswith("." + domain) for domain in PROTECTED_DOMAINS):
            reason = "Private AD namespace"
        elif target.startswith("cloudflare:"):
            zone = target.split(":", 1)[1]
            if name in protected:
                reason = "Managed by DDNS Updater"
            elif any(name == domain or name.endswith("." + domain)
                     for domain in PROTECTED_DOMAINS):
                reason = "Private AD namespace"
            elif name != zone and not name.endswith("." + zone):
                reason = "Name is outside the selected zone"
        try:
            address = str(ipaddress.IPv4Address(address))
        except ValueError:
            reason = reason or "Enter a valid IPv4 address"
        current = existing.get(key, [])
        a = sorted({value for value, kind in current if kind == "A"})
        if any(kind == "CNAME" for _, kind in current) or len(a) > 1:
            reason = reason or "Existing CNAME or multiple A records require review"
        action = "Conflict" if reason else "Add" if not a else "Unchanged" if a == [address] else "Update"
        rows.append({"line": reader.line_num, "destination": target, "name": name,
                     "address": address, "current": ", ".join(a), "action": action, "reason": reason})
    for row in rows:
        if counts[row["destination"], row["name"]] > 1:
            row.update(action="Conflict", reason="Duplicate destination and hostname in CSV")
    return rows


def demo_settings(change):
    action, zone = change["action"], change["zone"]
    target = "cloudflare:" + zone
    with DEMO_LOCK:
        if target not in DEMO_ROWS:
            raise ValueError("Unknown Cloudflare zone.")
        if action == "default" and isinstance(change.get("enabled"), bool):
            DEMO_DEFAULTS[zone] = change["enabled"]
            return
        name = change["name"]
        if not any(n == name and kind == "A" for n, _, kind in DEMO_ROWS[target]):
            raise ValueError("Select an existing Cloudflare A record.")
        if action == "enroll":
            DEMO_DDNS.add(name)
        elif action == "unenroll":
            DEMO_DDNS.discard(name)
        else:
            raise ValueError("Unknown DDNS action.")


def demo_change(change):
    target, name, action = (change[k] for k in ("destination", "name", "action"))
    if target not in DEMO_ROWS or action not in ("add", "edit", "delete"):
        raise ValueError("Invalid destination or action.")
    csv_buffer = io.StringIO()
    writer = csv.writer(csv_buffer)
    writer.writerow(["destination", "name", "type", "address"])
    writer.writerow([target, name, "A", change["expected"] if action == "delete" else change["address"]])
    with DEMO_LOCK:
        row, = preview(csv_buffer.getvalue(), inventory(), DEMO_DDNS)
        enroll = change.get("enroll") is True
        if enroll and (action != "add" or not target.startswith("cloudflare:")):
            raise ValueError("Only new Cloudflare A records can be enrolled here.")
        if row["reason"]:
            raise ValueError(row["reason"])
        if action == "add" and row["current"]:
            raise ValueError("That name already exists. Use Edit.")
        original = str(change.get("original_name", name)).lower().rstrip(".") if action == "edit" else row["name"]
        if any(original == zone or original.endswith("." + zone) for zone in PROTECTED_DOMAINS):
            raise ValueError("Protected internal records are outside this editor.")
        current = [value for host, value, kind in DEMO_ROWS[target] if host == original and kind == "A"]
        if action != "add" and current != [change["expected"]]:
            raise ValueError("The record changed. Refresh and try again.")
        if action == "edit" and original != row["name"] and any(host == row["name"] for host, _, _ in DEMO_ROWS[target]):
            raise ValueError("That name already exists. Choose another hostname.")
        rows = [item for item in DEMO_ROWS[target] if item[0] != original or item[2] != "A"]
        if action != "delete":
            rows.append((row["name"], row["address"], "A"))
        DEMO_ROWS[target] = rows
        if action == "edit" and original in DEMO_DDNS and original != row["name"]:
            DEMO_DDNS.discard(original)
            DEMO_DDNS.add(row["name"])
        if action == "delete":
            DEMO_DDNS.discard(original)
        if enroll:
            DEMO_DDNS.add(row["name"])


AUDIT_DB = "/state/activity.sqlite3"


def audit_connection():
    database = sqlite3.connect(AUDIT_DB, timeout=10)
    os.chmod(AUDIT_DB, 0o600)
    database.execute("CREATE TABLE IF NOT EXISTS activity (id INTEGER PRIMARY KEY, timestamp REAL, operation TEXT, destination TEXT, hostname TEXT, status TEXT)")
    return database


def activity_log(recent=False):
    with audit_connection() as database:
        if recent:
            rows = database.execute(
                "SELECT timestamp, operation, destination, hostname, status FROM activity "
                "WHERE timestamp >= ? AND operation = 'add' AND destination LIKE 'cloudflare:%' AND status IN ('Completed', 'Needs review') "
                "ORDER BY id DESC LIMIT 1000", (time.time() - 86400,)).fetchall()
        else:
            rows = database.execute(
                "SELECT timestamp, operation, destination, hostname, status FROM activity ORDER BY id DESC LIMIT 1000"
            ).fetchall()
    return [{"timestamp": datetime.fromtimestamp(row[0], timezone.utc).isoformat(),
             "operation": row[1], "destination": row[2], "hostname": row[3], "status": row[4]} for row in rows]


def guarded_demo_write(path, change):
    if DEMO or path in ("/dns-record-preview", "/service-preview", "/provider-test", "/provider-preview", "/provider-compatibility") or (path == "/npm-certificate" and change.get("action") == "list"):
        return dispatch_change(path, change)
    operation = str(change.get("action", path.removeprefix("/")))[:80]
    destination = str(change.get("destination", change.get("source", "NPM" if path.startswith("/npm") else "DDNS" if "ddns" in path else "Editor")))[:260]
    names = change.get("original_name", change.get("name", change.get("names", "")))
    if path == "/provider-commit":
        with providers.LOCK:
            plan = providers.PLANS.get(change.get("plan_id"), {})
            operation = "provider-" + str(plan.get("candidate", {}).get("action", "commit"))
            destination = "provider:" + str(plan.get("id", "unknown"))
            names = plan.get("candidate", {}).get("name", "")
    if path == "/service-stage-proxy":
        names = change.get("name", "")
        destination = "NPM disabled route"
    if path == "/dns-record-commit":
        pending=dns_records.PLANS.get(change.get("plan_id"),{})
        names=pending.get("name","");destination=pending.get("ident","DNS");operation="dns-record-"+pending.get("action","commit")
    if path == "/service-commit":
        plan = service_workflow.PLANS.get(change.get("plan_id"), {})
        names = plan.get("name", "")
        destination = "Coordinated service"
    if path == "/internal-hostname":
        destination = ", ".join(str(value) for value in change.get("targets", []))
    if isinstance(names, list):
        names = ", ".join(str(value) for value in names)
    names = str(names)[:2048]
    if path in ("/live-sync", "/live-import"):
        names = ", ".join(str(row.get("name", "")) for row in change.get("reviewed", []) if isinstance(row, dict))[:2048]
    with DEMO_LOCK:
        with audit_connection() as database:
            cursor = database.execute(
                "INSERT INTO activity(timestamp,operation,destination,hostname,status) VALUES(?,?,?,?,?)",
                (time.time(), operation, destination, names, "Started"))
            entry = cursor.lastrowid
        try:
            result = dispatch_change(path, change)
        except Exception:
            with audit_connection() as database:
                database.execute("UPDATE activity SET status = ? WHERE id = ?", ("Failed", entry))
            raise
        status = "Failed" if result.get("ok") is False or path == "/connections" and not all(result.get("verified", {}).values()) else "Completed"
        if (result.get("enrollment_failed") or result.get("proxy_created") is False or
            result.get("verified") is False or
            isinstance(result.get("results"), list) and any(not row.get("ok") for row in result["results"]) or
            isinstance(result.get("results"), dict) and any(value not in ("Created", "Already configured") for value in result["results"].values())):
            status = "Needs review"
        with audit_connection() as database:
            database.execute("UPDATE activity SET status = ? WHERE id = ?", (status, entry))
        return result


def guard_provider_ddns(ident, name):
    """Do not let an independently configured DNS adapter fight an existing updater."""
    with providers.LOCK:
        connection = providers.load().get(ident)
    if not connection or connection.get("provider") != "desec" or not ddns_connection_info()["status_url"]:
        return
    status = ddns_status()
    if status.get("error"):
        raise ValueError("DDNS status is unavailable. Reconnect it before changing public DNS.")
    if str(name).lower().rstrip(".") in ddns_tracked_names(status):
        raise ValueError("This hostname is managed by DDNS. Stop tracking it before editing through this adapter.")


def dispatch_change(path, change):
    global REQUIRE_PASSWORD
    if path == "/service-preview":
        return service_workflow.make_plan(globals(), change)
    if path == "/connections":
        return save_connections(change)
    if path == "/ddns-connection":
        password = change.get("password", "")
        if not isinstance(password, str) or not hmac.compare_digest(password.encode(), KEY.encode()):
            raise PermissionError("Administrator password confirmation failed.")
        with DEMO_LOCK:
            return ddns_connection_change(change)
    if path == "/provider-test":
        if DEMO: raise ValueError("Real provider connections are disabled in the sample environment.")
        return providers.configure(change, False)
    password = change.pop("password", "")
    with DEMO_LOCK:
        read_only = path in ("/service-preview", "/provider-preview", "/provider-compatibility") or path == "/npm-certificate" and change.get("action") == "list"
        if (password_required() and not read_only) or path in ("/demo-admin", "/live-admin", "/ddns-admin", "/npm-account", "/provider-save", "/provider-disconnect", "/service-stage-proxy"):
            if not isinstance(password, str) or not hmac.compare_digest(
                password.encode(), CONFIRMATION_KEY.encode()
            ):
                raise PermissionError("Administrator password confirmation failed.")
        if path == "/login-branding-admin":
            if not oidc_auth.AUTH:
                raise ValueError("SSO is not enabled.")
            return login_branding.save(change)
        if path == "/dns-record-commit":
            if not isinstance(password,str) or not hmac.compare_digest(password.encode(),CONFIRMATION_KEY.encode()):
                raise PermissionError("Administrator password confirmation is required for DNS records.")
            value=dns_records.commit(globals(),change.get("plan_id"))
            monitoring.WAKE.set()
            return value
        if path == "/service-stage-proxy":
            return service_workflow.stage_proxy(globals(), change)
        if path == "/service-commit":
            return service_workflow.commit(globals(), change.get("plan_id"))
        if path == "/provider-compatibility":
            return providers.compatibility(change.get("choices"))
        if path == "/provider-save":
            if DEMO: raise ValueError("Real provider connections are disabled in the sample environment.")
            return providers.configure(change, True)
        if path == "/provider-disconnect":
            return providers.disconnect(change.get("id"))
        if path == "/provider-preview":
            candidate = change.get("change", {})
            guard_provider_ddns(change.get("id"), candidate.get("name", ""))
            return providers.prepare(change.get("id"), candidate, PROTECTED_DOMAINS + tuple(PROTECTED))
        if path == "/provider-commit":
            plan = providers.PLANS.get(change.get("plan_id"), {})
            guard_provider_ddns(plan.get("id"), plan.get("candidate", {}).get("name", ""))
            return providers.commit(change.get("plan_id"))
        if path in ("/demo-admin", "/live-admin"):
            required = change["required"]
            if not isinstance(required, bool):
                raise ValueError("Expected a password requirement setting.")
            if oidc_auth.AUTH and not required:
                raise PermissionError("Administrator password confirmation is required while SSO is enabled.")
            if LIVE_WRITE:
                temp = SETTINGS.with_suffix(".tmp")
                temp.write_text("on" if required else "off")
                temp.replace(SETTINGS)
            REQUIRE_PASSWORD = required
            return {"required": required}
        if path == "/ddns-admin":
            if not ddns_write_enabled() or type(change["enabled"]) is not bool:
                raise ValueError("DDNS enrollment connection is not configured.")
            temp = DDNS_DEFAULT.with_suffix(".tmp")
            temp.write_text("on" if change["enabled"] else "off")
            temp.replace(DDNS_DEFAULT)
            return {"enabled": ddns_auto_enroll()}
        if path == "/internal-hostname":
            return create_internal_hostname(change)
        if path == "/npm-account":
            return npm_account_change(change)
        if path == "/npm-certificate":
            return npm_certificate(change)
        if path == "/npm-save":
            return npm_save_route(change)
        if path == "/npm-delete":
            return npm_delete(change)
        if path == "/ddns-remove":
            return remove_ddns(change["name"].lower().rstrip("."))
        if path == "/live-ddns":
            return enroll_cloudflare_record(change["zone"], change["name"].lower().rstrip("."))
        if path == "/live-change":
            return live_change(change)
        if path == "/live-import":
            return live_import(change)
        if path == "/live-sync":
            return live_sync(change)
        if path == "/demo-sync":
            return {"committed": demo_sync(change)}
        if path == "/demo-change":
            demo_change(change)
        else:
            demo_settings(change)
        return {"ok": True}


def live_import(change):
    status = ddns_status()
    protected = PROTECTED if status.get("error") else ddns_tracked_names(status)
    rows = preview(change["csv"], inventory(), protected)
    if status.get("error") and ddns_write_enabled() and any(row["destination"].startswith("cloudflare:") for row in rows):
        raise ValueError("DDNS status is unavailable. Retry after reconnecting it.")
    if not rows or rows != change.get("reviewed") or any(row["action"] == "Conflict" for row in rows):
        raise ValueError("The import changed or contains conflicts. Preview it again.")
    pending = [row for row in rows if row["action"] in ("Add", "Update")]
    if not pending:
        raise ValueError("No additions or updates to commit.")
    results = []
    for row in pending:
        try:
            result = live_change(dict(destination=row["destination"], name=row["name"], address=row["address"],
                                      type="A", expected=row["current"], action="add" if row["action"] == "Add" else "edit"))
            results.append({"name": row["name"], "destination": row["destination"], "ok": result.get("ok") is True})
        except (OSError, ValueError, KeyError):
            results.append({"name": row["name"], "destination": row["destination"], "ok": False,
                            "error": "Not confirmed. Refresh the inventory before retrying."})
    return {"results": results}


def live_sync(change):
    source = change["source"]
    if source not in PIS:
        raise ValueError("Choose a Pi-hole source.")
    target = change.get("target") or (next(pi for pi in PIS if pi != source) if len(PIS) == 2 else None)
    if target not in PIS or target == source:
        raise ValueError("Select two different configured Pi-holes for synchronization.")
    source_rows = pihole(source)
    target_rows = [(name, ip, "A") for name, ip in pihole(target)]
    rows = preview(change["csv"], {target: {"rows": target_rows}})
    if not rows or rows != change["reviewed"]:
        raise ValueError("The destination changed. Preview the sync again.")
    for row in rows:
        name = row["name"]
        if (row["action"] not in ("Add", "Update") or
            {ip for host, ip in source_rows if host == name} != {row["address"]} or
            any(name == zone or name.endswith("." + zone) for zone in PROTECTED_DOMAINS)):
            raise ValueError("A selected hostname is no longer eligible. Preview the sync again.")
    results = []
    for row in rows:
        try:
            pihole_change(target, row["name"], "add" if row["action"] == "Add" else "edit",
                          row["address"], row["current"])
            results.append({"name": row["name"], "ok": True})
        except (OSError, ValueError, KeyError) as error:
            message = str(error) if isinstance(error, ValueError) else "Pi-hole did not confirm the change."
            results.append({"name": row["name"], "ok": False, "error": message})
    return {"results": results}


def demo_sync(change):
    source = change["source"]
    if source not in PIS:
        raise ValueError("Invalid Pi-hole source.")
    target = next(pi for pi in PIS if pi != source)
    with DEMO_LOCK:
        rows = preview(change["csv"], inventory(), DEMO_DDNS)
        if not rows or rows != change["reviewed"]:
            raise ValueError("Inventory changed. Preview the sync again.")
        for row in rows:
            name, address = row["name"], row["address"]
            source_addresses = {ip for host, ip, kind in DEMO_ROWS[source] if host == name and kind == "A"}
            if row["destination"] != target or row["action"] not in ("Add", "Update") or source_addresses != {address}:
                raise ValueError("A selected record is no longer eligible. Preview again.")
        names = {row["name"] for row in rows}
        DEMO_ROWS[target] = [
            item for item in DEMO_ROWS[target] if item[0] not in names or item[2] != "A"
        ] + [(row["name"], row["address"], "A") for row in rows]
        return len(rows)



def render_index():
    html = Path(__file__).with_name("index.html").read_text()
    label = os.getenv("ARC_ENVIRONMENT", "").strip().upper()
    badge = ""
    if label in ("DEV", "TEST"):
        description = "Development" if label == "DEV" else "Test"
        badge = '<span class="instance-mark instance-mark-' + label.lower() + '" title="' + description + ' instance">' + label + '</span>'
        html = html.replace('aria-label="ARC — Address &amp; Record Console, by SysAdDad"',
                            'aria-label="ARC — Address &amp; Record Console, by SysAdDad · ' + label + '"', 1)
    return html.replace("<!--ARC_INSTANCE_BADGE-->", badge).encode("utf-8")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        # Authorization codes, state and other query values must not reach logs.
        super().log_message('%s %s', self.command, urlsplit(self.path).path)

    def redirect(self, location, cookies=()):
        self.send_response(303)
        self.send_header('Location', location)
        self.send_header('Cache-Control', 'no-store')
        self.send_header('Referrer-Policy', 'no-referrer')
        for value in cookies:
            self.send_header('Set-Cookie', value)
        self.send_header('Content-Length', '0')
        self.end_headers()

    def auth_route(self):
        auth = oidc_auth.AUTH
        path = urlsplit(self.path).path
        if not auth or not path.startswith('/auth/'):
            return False
        if self.command == 'GET' and path == '/auth/login':
            page = login_branding.render(auth.config.issuer, os.getenv("ARC_ENVIRONMENT", "").upper())
            page = page.replace(b'</body>', monitoring.login_brand_html().encode()+b'</body>')
            self.send(200, page, "text/html; charset=utf-8")
        elif self.command == 'GET' and path == '/auth/oidc/start':
            try:
                url, cookie = auth.start()
                self.redirect(url, [cookie])
            except Exception:
                self.send(503, {'error': 'SSO is unavailable. Use administrator password recovery or try again.'})
        elif self.command == 'GET' and path == '/auth/oidc/callback':
            try:
                cookie = auth.callback(parse_qs(urlsplit(self.path).query, keep_blank_values=True), self.headers)
                if cookie is None:
                    self.send(200, b'<!doctype html><html lang="en"><meta charset="utf-8"><title>Identity confirmed</title><h1>Identity confirmed</h1><p>Return to ARC to finish the reviewed action. You can close this window.</p></html>', 'text/html; charset=utf-8')
                else:
                    self.redirect('/', [cookie, auth.cookie(auth.STATE_COOKIE, '', 0)])
            except Exception:
                self.send(403, {'error': 'Sign-in or confirmation failed. Use ARC administrator password, or start a new sign-in.'})
        elif self.command == 'GET' and path == '/auth/local':
            if self.authorized(local_only=True):
                self.redirect('/')
        elif self.command == 'GET' and path == '/auth/session':
            if self.authorized():
                session = auth.session(self.headers)
                self.send(200, {'sso': True, 'identity': session['identity'] if session else {'name': 'Administrator password'},
                                'csrf': session['csrf'] if session else '', 'sso_confirmation': bool(session),
                                'password_confirmation_required': True})
        elif self.command == 'POST' and path in ('/auth/confirm/start', '/auth/confirm/status'):
            try:
                session = auth.session(self.headers)
                if not session or not auth.csrf_valid(self.headers, session):
                    raise PermissionError('Invalid confirmation session.')
                length = int(self.headers.get('Content-Length', '0'))
                if self.headers.get_content_type() != 'application/json' or not 0 < length <= 262144:
                    raise ValueError('Expected a JSON action.')
                body = json.loads(self.rfile.read(length))
                if not isinstance(body, dict):
                    raise ValueError('Expected a JSON action.')
                if path.endswith('/start'):
                    token, url, cookie = auth.begin_confirmation(self.headers, body.get('path'), body.get('change'))
                    data = json.dumps({'confirmation': token, 'url': url}).encode()
                    self.send_response(200)
                    self.send_header('Content-Type', 'application/json')
                    self.send_header('Cache-Control', 'no-store')
                    self.send_header('X-Content-Type-Options', 'nosniff')
                    self.send_header('Set-Cookie', cookie)
                    self.send_header('Content-Length', str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                else:
                    token = body.get('confirmation')
                    if not isinstance(token, str):
                        raise ValueError('Invalid confirmation.')
                    self.send(200, auth.confirmation_status(self.headers, token))
            except (PermissionError, oidc_auth.LoginError):
                self.send(403, {'error': 'SSO confirmation failed or expired. Use ARC administrator password instead.'})
            except (ValueError, TypeError, KeyError):
                self.send(400, {'error': 'Invalid confirmation request.'})
            except Exception:
                self.send(503, {'error': 'SSO confirmation is unavailable. Use ARC administrator password instead.'})
        elif self.command == 'POST' and path == '/auth/logout':
            session = auth.session(self.headers)
            if not session or not auth.csrf_valid(self.headers, session):
                self.send(403, {'error': 'Invalid sign-out request.'})
            else:
                self.redirect('/auth/login', [auth.logout(self.headers)])
        else:
            self.send(404, {'error': 'Page not found'})
        return True

    def send(self, status, body, content_type="application/json"):
        data = json.dumps(body).encode() if content_type == "application/json" else body
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Security-Policy", "frame-ancestors 'none'; base-uri 'self'; form-action 'self'")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def authorized(self, local_only=False):
        import base64
        expected = "Basic " + base64.b64encode(("admin:" + KEY).encode()).decode()
        if DEMO or hmac.compare_digest(self.headers.get("Authorization", "").encode(), expected.encode()):
            return True
        if oidc_auth.AUTH and not local_only:
            if oidc_auth.AUTH.session(self.headers):
                return True
            if self.command == 'GET' and urlsplit(self.path).path == '/':
                self.redirect('/auth/login')
            else:
                self.send(401, {'error': 'Sign in to ARC.', 'login_url': '/auth/login'})
            return False
        self.send_response(401)
        self.send_header("WWW-Authenticate", 'Basic realm="ARC"')
        self.end_headers()
        return False

    def do_GET(self):
        if self.path == "/healthz":
            return self.send(200, {"ok": True})
        if self.path == "/customer-brand-logo" and self.command == "GET":
            try:
                body, mime = monitoring.public_brand_image()
                return self.send(200, body, mime)
            except (OSError, ValueError):
                return self.send(404, {"error": "No customer logo configured."})
        if self.auth_route():
            return
        if not self.authorized():
            return
        if self.path == "/dns-records.js":
            return self.send(200, Path(__file__).with_name("dns-records.js").read_bytes(), "application/javascript; charset=utf-8")
        if self.path == "/dns-record-capabilities":
            return self.send(200, dns_records.capabilities(globals()))
        if urlsplit(self.path).path == "/dns-record-inventory":
            try:
                ident=parse_qs(urlsplit(self.path).query).get("destination",[""])[0]
                return self.send(200, dns_records.inventory(globals(),ident))
            except (OSError, ValueError, KeyError):
                return self.send(400, {"error":"DNS inventory unavailable. Check the selected connection."})
        if self.path == "/dashboard.js":
            return self.send(200, Path(__file__).with_name("dashboard.js").read_bytes(), "application/javascript; charset=utf-8")
        if self.path == "/dashboard":
            return self.send(200, monitoring.dashboard())
        if self.path.startswith("/customer-assets/"):
            try:
                body, mime = monitoring.image_bytes(self.path)
                return self.send(200, body, mime)
            except (OSError, ValueError):
                return self.send(404, {"error": "Image not found."})
        if self.path == '/auth-ui.js' and oidc_auth.AUTH:
            return self.send(200, Path(__file__).with_name('auth-ui.js').read_bytes(), 'application/javascript; charset=utf-8')
        if self.path == "/login-branding" and oidc_auth.AUTH:
            return self.send(200, {"settings": login_branding.public(login_branding.load(oidc_auth.AUTH.config.issuer)), "presets": login_branding.PRESETS, "icons": json.loads(Path(__file__).with_name("provider-icons.json").read_text())})
        if self.path == "/service-workflow.js":
            return self.send(200, Path(__file__).with_name("service-workflow.js").read_bytes(), "application/javascript; charset=utf-8")
        if self.path == "/service-options":
            with DEMO_LOCK:
                return self.send(200, service_workflow.options(globals()))
        if self.path == "/setup-wizard.js":
            return self.send(200, Path(__file__).with_name("setup-wizard.js").read_bytes(), "application/javascript; charset=utf-8")
        if self.path == "/setup-status":
            try:
                c=connection_info(); n=npm_account_info() if not DEMO else {}
                alternatives=providers.list_configs() if not DEMO else []
                configured=bool(c['piholes'] or c['zones'] or n.get('configured') or alternatives)
                state=onboarding.read(configured, DEMO)
                state.update(live_write=LIVE_WRITE, summary=[
                    str(len(c['piholes']))+' Pi-hole connection(s) saved',
                    str(len(c['zones']))+' Cloudflare zone(s) saved',
                    'Cloudflare credential: '+('saved' if c['token_configured'] else 'not configured'),
                    'NPM account: '+('saved' if n.get('configured') else 'not configured'),
                    str(len(alternatives))+' alternative-service connection(s) saved',
                    'DDNS status connection: '+('configured' if ddns_connection_info()['status_url'] else 'not configured; optional host/helper setup remains separate')])
                return self.send(200,state)
            except (OSError, ValueError, KeyError, TypeError):
                return self.send(400,{'error':'Setup progress could not be read. Check installation storage.'})
        if self.path == "/provider-ui.js":
            return self.send(200, Path(__file__).with_name("provider-ui.js").read_bytes(), "application/javascript; charset=utf-8")
        if self.path == "/provider-catalog":
            return self.send(200, providers.catalog())
        if self.path == "/provider-connections":
            return self.send(200, {"connections": [] if DEMO else providers.list_configs(), "live_write": LIVE_WRITE, "demo": DEMO})
        if urlsplit(self.path).path == "/provider-inventory":
            try:
                if DEMO: raise ValueError("Real provider connections are disabled in the sample environment.")
                ident=parse_qs(urlsplit(self.path).query).get("id", [""])[0]
                return self.send(200, providers.public_inventory(ident))
            except (ValueError, KeyError, TypeError, OSError):
                return self.send(400, {"error": "Provider inventory unavailable. Verify the saved connection and refresh."})
        if self.path == "/":
            html = render_index()
            if oidc_auth.AUTH:
                html = html.replace(b'<script>', b'<script src="/auth-ui.js"></script><script>', 1)
            self.send(200, html, "text/html; charset=utf-8")
        elif self.path in ("/activity", "/recent-publishes") and LIVE_WRITE:
            with DEMO_LOCK:
                self.send(200, {"rows": activity_log(self.path == "/recent-publishes")})
        elif self.path == "/ddns-address":
            self.send(200, {"address": ddns_address(ddns_status())})
        elif self.path == "/npm-options" and not DEMO:
            try:
                self.send(200, npm_options())
            except (OSError, ValueError, KeyError, TypeError):
                self.send(400, {"error": "NPM options unavailable. Check the service account connection."})
        elif self.path == "/npm-account" and not DEMO:
            with DEMO_LOCK:
                self.send(200, npm_account_info())
        elif self.path == "/ddns-connection" and not DEMO:
            self.send(200, ddns_connection_info())
        elif self.path == "/connections" and not DEMO:
            with DEMO_LOCK:
                self.send(200, connection_info())
        elif self.path == "/zone-template":
            self.send(200, json.loads(Path(__file__).with_name("cloudflare-zones.template.json").read_bytes()))
        elif self.path == "/inventory":
            with DEMO_LOCK:
                payload = {"demo": DEMO, "sources": inventory(),
                           "protected": sorted(DEMO_DDNS if DEMO else PROTECTED),
                           "protected_domains": list(PROTECTED_DOMAINS),
                           "live_write": LIVE_WRITE, "require_password": password_required(),
                           "piholes": connection_info()["piholes"]}
                if not DEMO:
                    payload["ddns_write"] = ddns_write_enabled()
                    payload["ddns_configured"] = bool(ddns_connection_info()["status_url"])
                    payload["ddns_auto"] = ddns_auto_enroll()
                    payload["ddns"] = ddns_status()
                    payload["npm"] = npm_routes()
                    payload["public_ip"] = ddns_address(payload["ddns"])
                    payload["protected"] = sorted(PROTECTED if payload["ddns"].get("error") else ddns_tracked_names(payload["ddns"]))
                if DEMO:
                    payload.update(require_password=REQUIRE_PASSWORD, defaults=dict(DEMO_DEFAULTS), public_ip=DEMO_PUBLIC_IP,
                                   routes=[{"name": "www.example.test",
                                            "upstream": "http://192.0.2.60:8080",
                                            "access": "Public", "tls": "Configured", "check": "Not probed"},
                                           {"name": "nas.example.test", "upstream": "http://192.0.2.10:8080",
                                            "access": "Private", "tls": "Configured", "check": "Not probed"}])
            self.send(200, payload)
        else:
            self.send(404, {"error": "Page not found"})

    def do_POST(self):
        if self.auth_route():
            return
        if not self.authorized():
            return
        if oidc_auth.AUTH and not oidc_auth.AUTH.csrf_valid(self.headers, oidc_auth.AUTH.session(self.headers)):
            return self.send(403, {'error': 'Invalid request origin or session confirmation. Refresh and try again.'})
        allowed = {"/preview", "/provider-compatibility", "/monitor-check", "/monitor-service", "/monitor-settings", "/monitor-smtp", "/monitor-smtp-test", "/customer-image", "/customer-branding", "/dns-record-preview"}
        if not DEMO: allowed.add("/setup-progress")
        if not DEMO:
            allowed.update(("/service-preview", "/ddns-connection", "/connections", "/checks", "/npm-account", "/provider-test", "/provider-save", "/provider-disconnect", "/provider-preview"))
        if not DEMO and oidc_auth.AUTH:
            allowed.add("/login-branding-admin")
        if DEMO:
            allowed.update(("/demo-change", "/demo-ddns", "/demo-sync", "/demo-admin"))
        if LIVE_WRITE:
            allowed.update(("/service-stage-proxy", "/service-commit", "/live-change", "/live-admin", "/ddns-admin", "/live-ddns", "/ddns-remove", "/npm-delete", "/npm-account", "/npm-save", "/npm-certificate", "/internal-hostname", "/live-sync", "/live-import", "/provider-commit", "/dns-record-commit"))
        if self.path not in allowed:
            return self.send(404, {"error": "Page not found"})
        if self.path != "/preview" and self.headers.get_content_type() != "application/json":
            return self.send(415, {"error": "Expected JSON."})
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= (3_000_000 if self.path == "/customer-image" else 262144):
                raise ValueError("CSV must be between 1 byte and 256 KiB.")
            raw = self.rfile.read(length).decode("utf-8")
            if self.path != "/preview":
                change = json.loads(raw)
                if not isinstance(change, dict):
                    raise ValueError("Expected a JSON object.")
                if self.path == "/dns-record-preview":
                    return self.send(200,dns_records.prepare(globals(),change))
                if self.path == "/monitor-check":
                    if monitoring.RUNNING.locked():
                        return self.send(200, {"ok": True, "detail": "Checks are already running."})
                    monitoring.WAKE.set()
                    return self.send(200, {"ok": True, "detail": "Checks queued. Results refresh automatically."})
                if self.path in ("/monitor-service", "/monitor-settings", "/monitor-smtp", "/monitor-smtp-test", "/customer-image", "/customer-branding"):
                    supplied = change.pop("password", "")
                    if not isinstance(supplied, str) or not KEY or not hmac.compare_digest(supplied.encode(), KEY.encode()):
                        raise PermissionError("Administrator password confirmation is required for dashboard settings.")
                    actions = {"/monitor-service": monitoring.save_service, "/monitor-settings": monitoring.save_settings,
                               "/monitor-smtp": monitoring.save_smtp, "/monitor-smtp-test": lambda d: monitoring.save_smtp(d, True),
                               "/customer-image": monitoring.upload, "/customer-branding": monitoring.save_branding}
                    value = actions[self.path](change)
                    if not DEMO:
                        with audit_connection() as db:
                            db.execute("INSERT INTO activity(timestamp,operation,destination,hostname,status) VALUES(?,?,?,?,?)", (time.time(), self.path[1:], "Dashboard", str(change.get("name", ""))[:253], "Completed"))
                    return self.send(200, value)
                if self.path == "/setup-progress":
                    return self.send(200,onboarding.save(change,providers.catalog()))
                if 'confirmation' in change:
                    if not oidc_auth.AUTH:
                        raise PermissionError('SSO confirmation is not enabled.')
                    try:
                        oidc_auth.AUTH.consume_confirmation(self.headers, change.pop('confirmation'), self.path, change)
                    except oidc_auth.LoginError as exc:
                        raise PermissionError(str(exc)) from exc
                    # Keep existing per-operation password checks intact after validated step-up.
                    change['password'] = CONFIRMATION_KEY
                self.send(200, check_records(change) if self.path == "/checks" else guarded_demo_write(self.path, change))
            else:
                with DEMO_LOCK:
                    status = ddns_status() if not DEMO else None
                    protected = DEMO_DDNS if DEMO else PROTECTED if status.get("error") else ddns_tracked_names(status)
                    rows = preview(raw, inventory(), protected)
                self.send(200, {"rows": rows})
        except PermissionError as exc:
            self.send(403, {"error": str(exc)})
        except OSError:
            self.send(502, {"error": "Request failed. Refresh inventory before retrying."})
        except (ValueError, csv.Error) as exc:
            self.send(400, {"error": str(exc)})
        except (KeyError, TypeError, AttributeError):
            self.send(400, {"error": "Invalid request. Check field values and refresh the inventory."})


if __name__ == "__main__":
    if not DEMO and not KEY:
        raise SystemExit("Set EDITOR_PASSWORD or explicitly enable DEMO=1.")
    if not DEMO and CONNECTIONS.exists():
        os.environ.update({k: v for k, v in json.loads(CONNECTIONS.read_text()).items() if k in CONNECTION_KEYS})
    sync_pi_ids()
    if not DEMO: monitoring.start(globals())
    ThreadingHTTPServer((os.getenv("BIND", "127.0.0.1"), 8090), Handler).serve_forever()

