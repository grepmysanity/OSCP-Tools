from autorecon.plugins import Report
import importlib.util
import pathlib
import sys

if "_oscp_report_support" not in sys.modules:
    spec = importlib.util.spec_from_file_location(
        "_oscp_report_support", pathlib.Path(__file__).with_name("_oscp_report_support.py")
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    sys.modules[spec.name] = module
support = sys.modules["_oscp_report_support"]


class HostIdentityEvidence(Report):
    def __init__(self):
        super().__init__()
        self.name = 'Host Identity Evidence'
        self.slug = 'host-identity-evidence'
        self.description = 'Attribute host labels from saved XML, certificates, redirects, and protocol output.'
        self.tags = ["default", "safe", "report", "local-addition"]

    def run_for(self, target):
        return support.run_report(self, target)

    async def run(self, targets):
        for target in targets:
            self.run_for(target)

    def build_report(self, target):
        import re
        import urllib.parse

        root = pathlib.Path(target.scandir).resolve()
        observations = set()
        host = r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,252}[A-Za-z0-9])?"
        patterns = {
            "certificate DNS name": re.compile(r"(?i)\b(?:DNS:|commonName=)\s*(" + host + ")"),
            "protocol host label": re.compile(r"(?im)\b(?:DNS_Computer_Name|NetBIOS_Computer_Name|dnsHostName)\s*:\s*(" + host + ")"),
        }
        def record(name, source, path):
            label = name.rstrip(".").lower()
            if re.fullmatch(host, label) and all(len(chunk) <= 63 and chunk for chunk in label.split(".")):
                observations.add((label, source, support.short(root, path)))

        for path in support.xml_paths(target):
            parsed = support.xml_file(path)
            if (parsed is None or path.stat().st_mtime < support.PROCESS_STARTED - 2
                    or not support.xml_addresses(parsed) & support.identity(target)):
                continue
            for node in parsed.findall("./host"):
                ips = {support.address(n.get("addr")) for n in node.findall("./address") if n.get("addr")}
                if not ips & support.identity(target):
                    continue
                for attr in node.findall("./hostnames/hostname"):
                    record(attr.get("name", ""), "XML host name", path)
                for script in node.iter("script"):
                    script_id = script.get("id", "")
                    for label, pattern in patterns.items():
                        if ("cert" in script_id and label.startswith("certificate")) or (
                            any(k in script_id for k in ("ntlm", "smb", "ldap")) and label.startswith("protocol")
                        ):
                            for match in pattern.finditer(script.get("output", "")):
                                record(match[1], label, path)
        for candidate in sorted(root.rglob("*")):
            if candidate.suffix not in (".txt", ".html") or not re.search(
                    r"(?i)(?:sslscan|ssl-cert|ldap|smb|rdp|whatweb|_curl)", candidate.name):
                continue
            path = support.beneath(root, candidate)
            if not path or path.stat().st_mtime < support.PROCESS_STARTED - 2:
                continue
            text = support.read(path) or ""
            for label, pattern in patterns.items():
                for match in pattern.finditer(text):
                    record(match[1], label, path)
            for match in re.finditer(r"(?im)^location:\s*(https?://\S+)", text):
                try:
                    label = urllib.parse.urlsplit(match[1]).hostname
                except ValueError:
                    continue
                if label:
                    record(label, "HTTP redirect destination", path)
        rows = [{"name": name, "source": source, "artifact": artifact}
                for name, source, artifact in sorted(observations)]
        names = {name for name, source, _ in observations if source != "HTTP redirect destination"}
        disagreement = len({name.split(".", 1)[0] for name in names}) > 1
        lines = ["- Multiple first labels across host identity sources. Review aliases and virtual-host context."] if disagreement else []
        lines.extend(f"- {r['name']} — {r['source']} — {r['artifact']}" for r in rows)
        return {"observations": rows, "identity_disagreement": disagreement}, lines or ["No attributed host labels were found."]
