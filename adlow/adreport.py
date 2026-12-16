#!/usr/bin/env python3
"""Build a local HTML report from an adlow/adhigh evidence directory."""

import html
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote


ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07]*(?:\x07|\x1b\\)")
MAX_CHARS = 300_000
STYLE = """
<style>
:root { color-scheme: dark; font-family: system-ui, sans-serif; }
body { margin: 0 auto; max-width: 1160px; padding: 2rem; background: #111827; color: #e5e7eb; line-height: 1.5; }
header { border-bottom: 1px solid #374151; padding-bottom: 1rem; }
h1 { font-size: 2rem; margin-bottom: .2rem; } h2 { margin-top: 2.4rem; }
.sub { color: #9ca3af; } .grid { display: flex; flex-wrap: wrap; gap: .7rem; margin-top: 1.2rem; }
.pill { padding: .4rem .75rem; border-radius: 999px; background: #1f2937; border: 1px solid #374151; }
.cards { display: grid; gap: .7rem; } .card { background: #1f2937; padding: .85rem 1rem; border-left: 4px solid #64748b; border-radius: 5px; }
.critical { border-color: #f87171; } .notable { border-color: #fbbf24; } .failed { border-color: #fb923c; }
.next { color: #a5b4fc; margin-top: .3rem; } code, pre { font-family: ui-monospace, monospace; }
code { overflow-wrap: anywhere; } details { margin: .65rem 0; background: #1f2937; border-radius: 5px; }
summary { cursor: pointer; padding: .8rem 1rem; } summary:hover { background: #283548; }
pre { margin: 0; padding: 1rem; border-top: 1px solid #374151; white-space: pre-wrap; overflow-wrap: anywhere; font-size: .85rem; }
a { color: #93c5fd; } small { color: #9ca3af; } .empty { color: #9ca3af; font-style: italic; }
</style>
"""


def clean(text):
    return ANSI.sub("", text)


def parse_leads(path):
    sections = {"Critical": [], "Notable": [], "Steps with no output": []}
    if not path.is_file():
        return sections
    current = None
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if line.startswith("## "):
            current = line[3:].strip()
        elif current in sections and line.startswith("- "):
            sections[current].append([line[2:].strip(), ""])
        elif current in sections and line.strip().startswith("- next:") and sections[current]:
            sections[current][-1][1] = line.split("- next:", 1)[1].strip().strip("`")
    return sections


def lead_cards(items, css):
    if not items:
        return '<p class="empty">None recorded.</p>'
    return '<div class="cards">' + "".join(
        f'<div class="card {css}">{html.escape(title)}'
        + (f'<div class="next">Next: <code>{html.escape(next_step)}</code></div>' if next_step else "")
        + '</div>' for title, next_step in items
    ) + '</div>'


def evidence_files(directory):
    return sorted((p for p in directory.iterdir() if p.is_file() and p.name != "TOP-LEADS.md"),
                  key=lambda p: (p.name != "commands.log", p.name))


def build(directory, report, tool, status):
    directory = directory.resolve()
    report = report.expanduser().absolute()
    if not directory.is_dir():
        raise ValueError(f"Evidence directory does not exist: {directory}")
    leads = parse_leads(directory / "TOP-LEADS.md")
    files = evidence_files(directory)
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    parts = ["<!doctype html><html><head><meta charset='utf-8'>",
             "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">",
             f"<title>{html.escape(tool)} report</title>", STYLE,
             "</head><body><header>", f"<h1>{html.escape(tool)} report</h1>",
             f'<div class="sub">Generated {stamp} from {html.escape(str(directory))}</div>',
             '<div class="grid">',
             f'<span class="pill">Exit status: {html.escape(status)}</span>',
             f'<span class="pill">Critical: {len(leads["Critical"])}</span>',
             f'<span class="pill">Notable: {len(leads["Notable"])}</span>',
             f'<span class="pill">Unverified steps: {len(leads["Steps with no output"])}</span>',
             f'<span class="pill">Evidence files: {len(files)}</span>',
             '</div></header>']
    for section, css in (("Critical", "critical"), ("Notable", "notable"),
                         ("Steps with no output", "failed")):
        parts += [f'<h2>{html.escape(section)}</h2>', lead_cards(leads[section], css)]
    parts.append('<h2>Evidence and commands</h2><p class="sub">Expand a step to read it. Open the linked source for full output.</p>')
    for path in files:
        relative = os.path.relpath(path, report.parent).replace(os.sep, "/")
        href = quote(relative, safe="/.-_~")
        title = html.escape(path.name)
        try:
            text = clean(path.read_text(encoding="utf-8", errors="replace"))
        except OSError as exc:
            text = f"Unable to read: {exc}"
        clipped = len(text) > MAX_CHARS
        if clipped:
            text = text[:MAX_CHARS] + "\n\n[Preview limited; open the source file for the complete output.]"
        parts += [f'<details><summary>{title} <small>({path.stat().st_size:,} bytes)</small></summary>',
                  f'<pre>{html.escape(text)}</pre>',
                  f'<p style="padding:0 1rem"><a href="{href}">Open source file</a></p></details>']
    parts.append('</body></html>')
    report.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(report, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as out:
        out.write("".join(parts))
    print(f"HTML report: {report}")


if __name__ == "__main__":
    if len(sys.argv) != 5:
        raise SystemExit("Usage: adreport.py EVIDENCE_DIR REPORT.html TOOL EXIT_STATUS")
    build(Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3], sys.argv[4])
