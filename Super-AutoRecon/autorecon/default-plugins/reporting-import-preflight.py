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


class ImportPreflight(Report):
    def __init__(self):
        super().__init__()
        self.name = 'Import Preflight'
        self.slug = 'import-preflight'
        self.description = 'Check the current evidence for unreadable files and credential indicators without revealing values.'
        self.tags = ["default", "safe", "report", "local-addition"]

    def run_for(self, target):
        return support.run_report(self, target)

    async def run(self, targets):
        for target in targets:
            self.run_for(target)

    def build_report(self, target):
        root = pathlib.Path(target.scandir).resolve()
        issues = []
        examined = 0
        candidates = [root / name for name in ("_commands.log", "_errors.log")]
        candidates.extend(p for p in root.rglob("*") if
                          p.is_file() and any(part in p.name.lower() for part in
                                              ("cookie", "_auth_", "headers", "_exposed_api", "_crawl", "_sensitive_files")))
        for candidate in sorted(set(candidates)):
            if not candidate.exists():
                continue
            name = candidate.relative_to(root).as_posix()
            path = support.beneath(root, candidate)
            text = support.read(path) if path else None
            if text is None:
                issues.append({"artifact": name, "issue": "unreadable, too large, or outside the artifact directory"})
                continue
            examined += 1
            for line in sorted(set(support.credential_indicators(text))):
                issues.append({"artifact": name, "line": line, "issue": "possible credential value"})
        lines = [f"- Examined {examined} selected evidence files."]
        lines.extend(f"- {i['artifact']}" + (f" line {i['line']}" if "line" in i else "") + f" — {i['issue']}"
                     for i in issues)
        return {"examined": examined, "issues": issues}, lines
