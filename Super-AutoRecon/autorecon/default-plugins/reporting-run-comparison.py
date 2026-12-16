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


class RunComparison(Report):
    def __init__(self):
        super().__init__()
        self.name = 'Run Comparison'
        self.slug = 'run-comparison'
        self.description = 'Compare current evidence with an explicitly selected consistency report.'
        self.tags = ["default", "safe", "report", "local-addition"]

    def run_for(self, target):
        return support.run_report(self, target)

    async def run(self, targets):
        for target in targets:
            self.run_for(target)

    def configure(self):
        self.add_option("baseline", help="Path to the prior host's _evidence_consistency.json")

    def build_report(self, target):
        import json
        import re

        prior = self.get_option("baseline")
        if not prior:
            return {"status": "skipped", "reason": "No baseline supplied"}, [
                "No baseline selected. Supply the prior host's consistency JSON to compare it with this run."
            ]
        current = support.snapshot(target)
        try:
            path = pathlib.Path(prior).expanduser()
            if not path.is_file():
                raise ValueError
            before = json.loads(support.read(path) or "")["snapshot"]
            if not isinstance(before, dict) or not isinstance(before.get("observations"), dict):
                raise ValueError
        except (KeyError, ValueError, TypeError, OSError):
            return {"status": "failed", "reason": "Unreadable or invalid consistency export"}, [
                "The selected baseline is unreadable or does not contain a valid snapshot."
            ]
        if before.get("target") != current["target"] or before.get("run_id") == current["run_id"]:
            return {"status": "failed", "reason": "Choose an earlier run for the same target"}, [
                "Choose an earlier run for the same target."
            ]
        previous = before["observations"]
        now = current["observations"]
        changed = []
        for endpoint in sorted(set(previous) | set(now)):
            if not re.fullmatch(r"(?:tcp|udp)/\d{1,5}", endpoint):
                continue
            if endpoint not in previous or endpoint not in now:
                state = "indeterminate"
                note = "Observed only in the current run" if endpoint in now else "Observed only in the prior run"
            else:
                old = previous[endpoint]
                if not isinstance(old, dict):
                    continue
                if old.get("service_labels") == now[endpoint]["service_labels"]:
                    continue
                state, note = "changed", "The two runs recorded different service labels"
            changed.append({"endpoint": endpoint, "status": state, "detail": note})
        config_changed = before.get("config_sha256") != current["config_sha256"]
        plugins_changed = before.get("plugin_sha256") != current["plugin_sha256"]
        lines = [f"- Configuration hashes changed: {config_changed}",
                 f"- Recorded plugin hashes changed: {plugins_changed}"]
        lines += [f"- {r['endpoint']}: **{r['status']}** — {r['detail']}" for r in changed]
        return {"config_changed": config_changed, "plugins_changed": plugins_changed, "changes": changed}, lines
