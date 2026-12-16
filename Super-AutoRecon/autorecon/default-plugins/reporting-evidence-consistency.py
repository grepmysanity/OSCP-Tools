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


class EvidenceConsistency(Report):
    def __init__(self):
        super().__init__()
        self.name = 'Evidence Consistency'
        self.slug = 'evidence-consistency'
        self.description = 'Flag stale, mismatched, or contradictory saved artifacts without issuing requests.'
        self.tags = ["default", "safe", "report", "local-addition"]

    def run_for(self, target):
        return support.run_report(self, target)

    async def run(self, targets):
        for target in targets:
            self.run_for(target)

    def build_report(self, target):
        import json

        root = pathlib.Path(target.scandir).resolve()
        issues = []
        for path in support.xml_paths(target):
            name = support.short(root, path)
            if path.stat().st_mtime < support.PROCESS_STARTED - 2:
                issues.append({"artifact": name, "issue": "predates this process"})
            parsed = support.xml_file(path)
            if parsed is None:
                issues.append({"artifact": name, "issue": "unreadable or invalid Nmap XML"})
                continue
            ips = support.xml_addresses(parsed)
            if not ips:
                issues.append({"artifact": name, "issue": "target identity is absent from XML"})
            elif ips - support.identity(target):
                issues.append({"artifact": name, "issue": "XML contains an unexpected target identity"})
            if parsed.find("./runstats/finished[@exit='success']") is None:
                issues.append({"artifact": name, "issue": "successful completion is absent"})
        for name in ("_run_manifest.json", "_sysreptor.json"):
            path = pathlib.Path(target.basedir) / name
            if not path.exists():
                continue
            try:
                data = json.loads(support.read(path) or "")
                if not isinstance(data, dict):
                    raise ValueError
            except ValueError:
                issues.append({"artifact": name, "issue": "unreadable or invalid JSON"})
                continue
            if data.get("run_id") != support.run_id() or path.stat().st_mtime < support.PROCESS_STARTED - 2:
                issues.append({"artifact": name, "issue": "belongs to a prior or unidentified report export"})
            if data.get("ip") and support.address(data["ip"]) not in support.identity(target):
                issues.append({"artifact": name, "issue": "export identity differs from the current target"})
        snap = support.snapshot(target)
        for endpoint, row in snap["observations"].items():
            if len(row["service_labels"]) > 1:
                issues.append({"artifact": ", ".join(row["artifacts"]),
                               "issue": f"Multiple service labels for {endpoint}: {', '.join(row['service_labels'])}"})
        return {"issues": issues, "snapshot": snap}, [
            f"- {i['artifact']} — {i['issue']}" for i in issues
        ] or ["No inconsistencies were detected in the artifacts checked."]
