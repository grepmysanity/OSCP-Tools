"""Bounded, offline file readers and attribution shared by the evidence reports."""
import datetime as dt
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import tempfile
import time
import uuid
import xml.etree.ElementTree as ET

from autorecon.config import config

PROCESS_STARTED = time.time()
PROCESS_ID = "run-" + uuid.uuid4().hex
MAX_TEXT = 2_000_000
REPORTS = (
    "service-check-ledger", "evidence-consistency", "run-comparison",
    "host-identity-evidence", "import-preflight",
)
CREDENTIAL_FLAGS = re.compile(
    r"(?i)\b(?:authorization|proxy-authorization)\s*:\s*(?:bearer|basic)\s+[^\s\x60]+"
    r"|\b(?:set-cookie|cookie)\s*:\s*[\w.-]+=[^\s;\x60]+"
    r"|(?:https?|ftp)://[^/@\s:]+:[^/@\s]+@"
    r"|--(?:global\.)?(?:cookie|password|token|api-key)(?:=|\s+)[^\s\x60]+"
    r"|\b[A-Za-z0-9_.-]*(?:password|token|secret|api[_-]?key)[A-Za-z0-9_.-]*['\"]?\s*[:=]\s*['\"]?[^\s;,&\x60\"']+"
)
REDACTED = re.compile(r"(?i)(?:\b(?:redacted|omitted|example|placeholder|name=value|your[_-]?token)\b|\bftp://anonymous:anonymous@)")


def run_id():
    directory = Path(config.get("output") or "").name
    if re.fullmatch(r"run-[A-Za-z0-9_-]{8,80}", directory):
        return directory
    return PROCESS_ID


def address(value):
    try:
        return str(ipaddress.ip_address(str(value)))
    except ValueError:
        return str(value).rstrip(".").lower()


def beneath(root, candidate):
    try:
        path = Path(candidate)
        if not path.is_absolute():
            path = root / path
        path = path.resolve(strict=True)
        return path if path.is_relative_to(root.resolve()) and path.is_file() else None
    except (OSError, RuntimeError, TypeError):
        return None


def short(root, path):
    return path.relative_to(root.resolve()).as_posix()


def read(path):
    try:
        with path.open(encoding="utf-8", errors="replace") as f:
            text = f.read(MAX_TEXT + 1)
        return text if len(text) <= MAX_TEXT else None
    except OSError:
        return None


def xml_file(path):
    text = read(path)
    if text is None:
        return None
    try:
        root = ET.fromstring(text)
        return root if root.tag == "nmaprun" else None
    except ET.ParseError:
        return None


def xml_paths(target):
    root = Path(target.scandir).resolve()
    candidates = list(root.rglob("*.xml"))
    return sorted({p for path in candidates if (p := beneath(root, path))}, key=str)


def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def identity(target):
    return {address(target.address), address(getattr(target, "ip", target.address))}


def xml_addresses(root):
    return {address(n.get("addr")) for n in root.findall("./host/address")
            if n.get("addrtype") in ("ipv4", "ipv6") and n.get("addr")}


def settings_snapshot():
    result = {}
    for key in ("config_file", "global_file"):
        value = config.get(key)
        if value and Path(value).is_file():
            result[key] = digest(Path(value))
    return result


def execution_snapshot(target):
    """Use only code recorded for the live target and planned port/service records."""
    entries = list(target.scans.get("ports", {}).values())
    for group in target.scans.get("services", {}).values():
        entries.extend(group.values())
    versions = {}
    for row in entries:
        plugin = row.get("plugin")
        method = getattr(plugin, "run", None)
        code = getattr(method, "__code__", None)
        path = Path(code.co_filename) if code else None
        if path and path.is_file():
            versions[plugin.slug] = digest(path)
    return versions


def snapshot(target):
    scan_dir = Path(target.scandir).resolve()
    observations = {}
    for path in xml_paths(target):
        root = xml_file(path)
        if root is None or root.find("./runstats/finished[@exit='success']") is None:
            continue
        if path.stat().st_mtime < PROCESS_STARTED - 2 or not (xml_addresses(root) & identity(target)):
            continue
        for host in root.findall("./host"):
            owned = {address(n.get("addr")) for n in host.findall("./address")
                     if n.get("addrtype") in ("ipv4", "ipv6") and n.get("addr")}
            if not owned & identity(target):
                continue
            for item in host.findall("./ports/port"):
                state = item.find("state")
                port = item.get("portid", "")
                protocol = item.get("protocol")
                if state is None or state.get("state") != "open" or protocol not in ("tcp", "udp") or not port.isdecimal():
                    continue
                name = item.find("service")
                key = f"{protocol}/{int(port)}"
                row = observations.setdefault(key, {"service_labels": [], "artifacts": []})
                if name is not None and (label := name.get("name", "")) and re.fullmatch(r"[-A-Za-z0-9_.]{1,60}", label):
                    row["service_labels"] = sorted(set(row["service_labels"]) | {label})
                row["artifacts"] = sorted(set(row["artifacts"]) | {short(scan_dir, path)})
    return {"run_id": run_id(), "target": address(target.address), "config_sha256": settings_snapshot(),
            "plugin_sha256": execution_snapshot(target), "observations": observations}


def credential_indicators(text):
    for match in CREDENTIAL_FLAGS.finditer(text):
        if not REDACTED.search(match.group()):
            yield text.count("\n", 0, match.start()) + 1


def selected(plugin, target):
    if not isinstance(getattr(target.autorecon, "tags", None), (list, tuple, set)):
        return False
    if plugin.slug in (config.get("reports") or ()):
        return True
    members = set(plugin.tags)
    return (any(set(group) <= members for group in target.autorecon.tags)
            and not any(set(group) <= members for group in target.autorecon.excluded_tags))


def write(target, path, text):
    plugin = target.autorecon.plugins.get("coverage-summary")
    writer = getattr(plugin, "write_artifact", None)
    if writer:
        writer(path, text)
        return
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as f:
        temp = Path(f.name)
        try:
            f.write(text)
            f.close()
            temp.replace(path)
        finally:
            temp.unlink(missing_ok=True)


def run_report(plugin, target):
    records = vars(target).setdefault("_oscp_evidence_reports", {})
    if plugin.slug in records:
        return records[plugin.slug]
    payload, plain_lines = plugin.build_report(target)
    name = "_" + plugin.slug.replace("-", "_")
    base = Path(target.basedir)
    used = payload.get("status") != "skipped"
    code = Path(plugin.build_report.__code__.co_filename)
    payload.update(
        run_id=run_id(), target=address(target.address),
        generated_utc=dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
    )
    write(target, base / (name + ".json"), json.dumps(payload, indent=2) + "\n")
    write(target, base / (name + ".md"), "# " + plugin.name + "\n\n" + "\n".join(plain_lines) + "\n")
    record = {"slug": plugin.slug, "file": code.name, "sha256": digest(code),
              "artifacts": [name + ".json", name + ".md"], "status": payload.get("status", "completed"),
              "executed": used, "recorded_commands": 0}
    records[plugin.slug] = record
    return record
