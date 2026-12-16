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


class ServiceCheckLedger(Report):
    def __init__(self):
        super().__init__()
        self.name = 'Service Check Ledger'
        self.slug = 'service-check-ledger'
        self.description = 'Classify recorded service checks and link to the artifacts that support each status.'
        self.tags = ["default", "safe", "report", "local-addition"]

    def run_for(self, target):
        return support.run_report(self, target)

    async def run(self, targets):
        for target in targets:
            self.run_for(target)

    def build_report(self, target):
        import re

        root = pathlib.Path(target.scandir).resolve()
        errors = support.read(root / "_errors.log") or ""
        failures = {}
        current_tag = None
        for line in errors.splitlines():
            if line.startswith("[*]"):
                match = re.search(r"Service scan .+ \(([^)]+)\).+non-zero exit code \((-?\d+)\)", line)
                current_tag = (match[1], int(match[2])) if match else None
            elif current_tag and line.startswith("[-] Command: "):
                tag, status = current_tag
                failures[(tag, line.removeprefix("[-] Command: "))] = status
        rows = []
        for service, entries in target.scans.get("services", {}).items():
            label = f"{service.protocol}/{service.port}"
            for key, entry in sorted(entries.items()):
                plugin = entry.get("plugin")
                slug = getattr(plugin, "slug", key)
                tag = f"{service.tag()}/{slug}"
                reasons, files, signals = [], set(), []
                for command, output, stderr in entry.get("commands", ()):
                    if (status := failures.get((tag, command))) is not None:
                        signals.append("failed")
                        reasons.append(f"Nonzero exit {status} in _errors.log")
                    if (error_file := support.beneath(root, stderr)):
                        files.add(support.short(root, error_file))
                        error_text = support.read(error_file) or ""
                        if re.search(r"(?im)^\s*(?:error:|fatal:|traceback|permission denied|invalid value\b)", error_text):
                            signals.append("failed")
                            reasons.append("Diagnostic error in stderr")
                    artifact = support.beneath(root, output)
                    if not artifact:
                        signals.append("indeterminate")
                        reasons.append("No readable result artifact recorded")
                        continue
                    files.add(support.short(root, artifact))
                    if artifact.stat().st_mtime < support.PROCESS_STARTED - 2:
                        signals.append("indeterminate")
                        reasons.append("Recorded result artifact predates this process")
                        continue
                    text = support.read(artifact)
                    if artifact.suffix == ".xml":
                        parsed = support.xml_file(artifact)
                        if parsed is None or parsed.find("./runstats/finished[@exit='success']") is None:
                            signals.append("indeterminate")
                            reasons.append("XML completion could not be established")
                        elif parsed.find(".//port/state[@state='open']") is not None or parsed.find(".//script[@output]") is not None:
                            signals.append("completed with observations")
                        else:
                            signals.append("completed with no observations")
                    elif text and re.search(r"(?im)^\s*(?:error:|fatal:|traceback|permission denied|invalid value\b)", text):
                        signals.append("failed")
                        reasons.append("Diagnostic error in result artifact")
                    elif text and re.search(r"(?im)^HTTP/\S+\s+\d{3}\b", text):
                        signals.append("completed with observations")
                    else:
                        signals.append("indeterminate")
                        reasons.append("The artifact does not establish a completed check")
                if entry.get("skip_reason"):
                    state = "skipped"
                    reasons = ["The engine supplied a skip reason"]
                elif "failed" in signals:
                    state = "failed"
                elif not signals or "indeterminate" in signals:
                    state = "indeterminate"
                    if not signals:
                        reasons.append("No command outcome recorded; this check may run in process")
                elif "completed with observations" in signals:
                    state = "completed with observations"
                else:
                    state = "completed with no observations"
                if "failed" in signals and "_errors.log" not in files and any(
                    reason.startswith("Nonzero exit") for reason in reasons
                ):
                    files.add("_errors.log")
                rows.append({"endpoint": label, "plugin": slug, "status": state,
                             "artifacts": sorted(files), "reasons": sorted(set(reasons))})
        ordered = sorted(rows, key=lambda row: (row["endpoint"], row["plugin"]))
        lines = [f"- {row['endpoint']} / {row['plugin']} — **{row['status']}**"
                 + (f" ({'; '.join(row['reasons'])})" if row["reasons"] else "")
                 + (f" — artifacts: {', '.join(row['artifacts'])}" if row["artifacts"] else "")
                 for row in ordered]
        return {"checks": ordered}, lines or ["No per-service execution records were available."]
