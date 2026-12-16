import collections
import pathlib
from tempfile import NamedTemporaryFile
import json
import os
import re
import shlex
import xml.etree.ElementTree as ET

from autorecon.config import config
from autorecon.plugins import Report


ARTIFACTS = {
    "portscan-all-tcp-ports": ("_full_tcp_nmap.xml",),
    "portscan-top-tcp-ports": ("_quick_tcp_nmap.xml",),
    "portscan-guess-tcp-ports": ("_custom_ports_tcp_nmap.xml", "_quick_tcp_nmap.xml"),
    "portscan-top-100-udp-ports": ("_top_100_udp_nmap.xml", "_custom_ports_udp_nmap.xml", "udp-top100.xml"),
}
WARNINGS = {
    "Nmap script failure": r"ERROR: Script execution failed",
    "Nikto error limit": r"ERROR: \*\*\* Error limit",
    "SMB connection failure": r"Broken Pipe Error|Failed to receive bytes",
    "SMB RPC failure": r"RPC lookup failed",
}


def read(path):
    try:
        return path.read_text(errors="replace")
    except OSError:
        return ""


def write(path, text):
    with NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as f:
        temp = pathlib.Path(f.name)
        try:
            f.write(text)
            # A private output root created by the sudo operator can contain private, operator-owned exports.
            output = config.get("output")
            uid, gid = os.environ.get("SUDO_UID", ""), os.environ.get("SUDO_GID", "")
            if os.geteuid() == 0 and output and uid.isdecimal() and gid.isdecimal() and int(uid) > 0:
                root = pathlib.Path(output).resolve()
                st = root.stat()
                if path.parent.resolve().is_relative_to(root) and st.st_uid == int(uid) and not st.st_mode & 0o077:
                    os.fchown(f.fileno(), int(uid), int(gid))
            f.close()
            temp.replace(path)
        finally:
            temp.unlink(missing_ok=True)


def parse_scan(path):
    record = {"file": path.name, "protocols": [], "finished": False, "exit": None, "state_counts": {}}
    try:
        root = ET.parse(path).getroot()
        if root.tag != "nmaprun":
            raise ValueError("expected Nmap XML")
        finished = root.find("runstats/finished")
        protocols = {node.get("protocol") for node in root.findall("./scaninfo")}
        states = collections.Counter()
        open_ports = set()
        for node in root.iter("port"):
            protocol = node.get("protocol")
            protocols.add(protocol)
            state = node.find("state")
            if state is None:
                continue
            name = state.get("state", "unknown")
            states[name] += 1
            if name == "open" and protocol and node.get("portid"):
                open_ports.add((protocol, node.get("portid")))
        for extra in root.iter("extraports"):
            states[extra.get("state", "unknown")] += int(extra.get("count", "0"))
        record.update(protocols=sorted(protocols - {None}), finished=finished is not None,
                      exit=finished.get("exit") if finished is not None else None,
                      open_ports=len(open_ports), state_counts=dict(states))
        return record, open_ports
    except (ET.ParseError, ValueError, OSError) as e:
        record["error"] = type(e).__name__
        return record, set()


def expected_artifacts(slug, entry, scans):
    paths = set()
    for item in entry.get("commands", ()):
        try:
            argv = shlex.split(item[0])
        except ValueError:
            continue
        paths.update(pathlib.Path(output).name for flag, output in zip(argv, argv[1:]) if flag == "-oX")
    if paths:
        return paths
    candidates = ARTIFACTS.get(slug, ())
    if slug == "portscan-guess-tcp-ports":
        candidates = candidates[:1]  # This disambiguates a quick-TCP file created by another plugin.
    return set(candidates) & scans.keys() or set(candidates[:1])


def collect(target):
    directory = pathlib.Path(target.scandir)
    xml = sorted((directory / "xml").glob("*.xml"))
    optional_udp = directory / "udp-top100.xml"
    if optional_udp.is_file():
        xml.append(optional_udp)
    scans, unique_open = {}, set()
    for path in xml:
        scan, opened = parse_scan(path)
        scans[path.name] = scan
        if scan["finished"] and scan["exit"] == "success":
            unique_open.update(opened)

    plan = []
    for slug, entry in sorted(target.scans["ports"].items()):
        artifacts = sorted(expected_artifacts(slug, entry, scans))
        reason = ""
        if not entry.get("commands") and not any(name in scans for name in artifacts):
            if slug == "portscan-top-100-udp-ports" and os.geteuid() != 0:
                status, reason = "skipped", "UDP collection requires an elevated profile"
            elif not artifacts:
                status, reason = "unknown", "No XML artifact was declared by this plugin"
            else:
                status = "missing"
        elif not artifacts or any(name not in scans for name in artifacts):
            status = "missing"
        else:
            status = "finished" if all(scans[n]["finished"] and scans[n]["exit"] == "success"
                                       for n in artifacts) else "failed"
        plan.append({"plugin": slug, "artifacts": artifacts, "status": status, "reason": reason})
    if optional_udp.is_file() and not any(optional_udp.name in row["artifacts"] for row in plan):
        scanned = scans[optional_udp.name]
        status = "finished" if scanned["finished"] and scanned["exit"] == "success" else "failed"
        plan.append({"plugin": "supplemental-udp", "artifacts": [optional_udp.name], "status": status, "reason": ""})

    error_text = read(directory / "_errors.log")
    command_text = read(directory / "_commands.log")
    warnings, empty, zero_hits = [], [], []
    for path in sorted(directory.rglob("*.txt")):
        try:
            size = path.stat().st_size
        except OSError:
            continue
        if size > 5_000_000 or path.is_symlink():
            continue
        name = str(path.relative_to(directory))
        data = read(path)
        if size <= 1 and not path.name.startswith("_"):
            empty.append(name)
        elif "feroxbuster" in path.name and not re.search(r"(?m)^\d{3}\s+GET\s", data):
            zero_hits.append(name)
        if size <= 2_000_000:
            warnings.extend({"file": name, "warning": label}
                            for label, pattern in WARNINGS.items() if re.search(pattern, data, re.I))

    finished = {p for s in scans.values() if s["finished"] and s["exit"] == "success"
                for p in s["protocols"]}
    tcp_open = sum(protocol == "tcp" for protocol, _ in unique_open)
    udp_open = sum(protocol == "udp" for protocol, _ in unique_open)
    tcp_full = any(row["status"] == "finished" and
                   ("_full_tcp_nmap.xml" in row["artifacts"] or
                    row["plugin"] == "portscan-guess-tcp-ports" and "_quick_tcp_nmap.xml" in row["artifacts"])
                   for row in plan)
    excluded = config.get("exclude_tags") or ""
    complete = (bool(plan) and all(x["status"] == "finished" for x in plan) and
                all(x["finished"] and x["exit"] == "success" for x in scans.values()) and not error_text)
    return {
        "target": target.address, "root_output": pathlib.Path(target.basedir).stat().st_uid == 0,
        "run_id": os.environ.get("OSCP_RUN_ID") or None,
        "planned_port_plugins": sorted(target.scans["ports"]),
        "port_scan_status": plan,
        "tcp_commands": sum(l.startswith("nmap ") and "-sU" not in l for l in command_text.splitlines()),
        "udp_commands": sum(l.startswith("nmap ") and "-sU" in l for l in command_text.splitlines()),
        "service_plugin_instances": sum(len(x) for x in target.scans["services"].values()),
        "xml_scans": list(scans.values()),
        "nonzero_errors": error_text.count("non-zero exit code"),
        "timeout_evidence": bool(re.search(r"tim(?:ed? )?out|timeout", error_text, re.I)),
        "service_output_warnings": warnings, "configured_exclusions": excluded.split(","),
        "unmatched_service_names": sorted(target.autorecon.missing_services),
        "unresolved_target_names": "Startup failures can prevent this report from being written.",
        "udp_ambiguous_ports": max((s["state_counts"].get("open|filtered", 0)
                                   for s in scans.values() if "udp" in s["protocols"]), default=0),
        "tcp_open_ports": tcp_open, "udp_open_ports": udp_open,
        "tcp_full_confirmed": tcp_full, "udp_scanned": True if "udp" in finished else (
            False if any(r["plugin"] == "portscan-top-100-udp-ports" and r["status"] == "skipped" for r in plan)
            else None),
        "tcp_scan_suspect": "tcp" not in finished, "complete": complete,
        "empty_outputs": empty, "dirbuster_zero_hits": zero_hits, "rerun_commands": {},
    }


class CoverageSummary(Report):
    def __init__(self):
        super().__init__()
        self.name = "Coverage Summary"
        self.tags = ["default", "safe", "report", "local-addition"]

    def write_artifact(self, path, text):
        write(pathlib.Path(path), text)

    def collect(self, target):
        return collect(target)

    async def run(self, targets):
        for target in targets:
            info = self.collect(target)
            base = pathlib.Path(target.basedir)
            write(base / "_coverage.json", json.dumps(info, indent=2) + "\n")
            lines = [
                f"# AutoRecon scan coverage — {target.address}", "",
                f"- Complete XML/error check: {info['complete']}",
                f"- Nonzero command errors: {info['nonzero_errors']}",
                f"- Timeout evidence: {info['timeout_evidence']}",
                f"- Service-output warnings: {len(info['service_output_warnings'])}",
                f"- Distinct confirmed open ports: TCP {info['tcp_open_ports']}, UDP {info['udp_open_ports']}",
                f"- Full TCP artifact confirmed: {info['tcp_full_confirmed']}",
                f"- UDP open|filtered (no response): {info['udp_ambiguous_ports']}",
                f"- Configured exclusions: {', '.join(filter(None, info['configured_exclusions'])) or 'none'}",
                "", "## Planned and supplemental port scans", "",
            ]
            if info["tcp_scan_suspect"]:
                lines[2:2] = ["> **TCP SCAN SUSPECT.** No successful TCP XML artifact was found.", ""]
            lines.extend(f"- {r['plugin']}: {r['status']}" + (f" — {r['reason']}" if r["reason"] else "")
                         for r in info["port_scan_status"])
            lines += ["", "## Service-output warnings", ""]
            lines.extend(f"- {w['file']}: {w['warning']}" for w in info["service_output_warnings"])
            lines += ["", "## Empty or zero-result files", ""]
            lines.extend(f"- {name}" for name in sorted(set(info["empty_outputs"] + info["dirbuster_zero_hits"])))
            write(base / "_coverage.md", "\n".join(lines) + "\n")
