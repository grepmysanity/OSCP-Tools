#!/usr/bin/env python3
"""Site-wide drift guard. Runs in CI and blocks the Pages deploy when it fails.

Checks:
  cards      quick cards: pinned command tokens must still appear in the card AND its
             source page, and card links must resolve.
  checklist  checklist-static.html must mirror the cheatsheet.html checklist data
             (same items, same IDs, same text). Fix automatically:  python3 check-site.py --fix
  stuck      the "When stuck" index (pointers to fallback sections, labelled with each target's
             own heading) must be identical on cheatsheet.html and checklist-static.html, and
             the static page's item count must be current. --fix inserts/refreshes both.
  recognize  recognition-static.html must mirror recipes.js (same pattern IDs; each record's
             text fields present in its static article).
  regress    error patterns already fixed once must not come back (bulk edits reintroduce them).
  links      every internal link, search record and search route on the site must resolve,
             including anchors that cheatsheet.html / recognize.html build at runtime.

  notes      stuck-notes.html keeps one section per index group with the same pointers.

Baseline: python3 check-site.py --baseline  writes quality-baseline.json (counts, maturity mix,
filled note rows, audit log). Every normal run prints what changed against it.

Run from the repository root:  python3 check-site.py [--fix] [--baseline]
"""
import glob
import html
import json
import os
import re
import sys

PINNED = {
    'pivot-card.html': {
        'pivoting.html': ['interface_create --name', 'tunnel_start --tun', 'interface_add_route --name',
                          'listener_add --addr', '-accept-fingerprint', 'certificate_fingerprint', '-selfcert',
                          'server -p 8000 --reverse', 'R:socks', 'socks5 127.0.0.1 1080',
                          'ssh -N -L', 'ssh -N -D', 'ssh -N -R', 'sshuttle -r', 'autoroute'],
        'ad.html': ['--generate-hosts-file'],
    },
    'shell-card.html': {
        'tools.html': ['rlwrap', 'penelope -O', 'mkfifo', 'pty.spawn', 'stty raw -echo',
                       'Invoke-ConPtyShell', 'shell_reverse_tcp'],
        'transfers.html': ['uploadserver', 'impacket-smbserver', '-smb2support', 'certutil -urlcache',
                           '-hashfile', 'files=@'],
        'penelope.html': ['F12'],
    },
    'web-card.html': {
        'web.html': ['wpscan', 'joomscan', 'droopescan', 'php://filter', '{{7*7}}', 'xp_cmdshell',
                     'INTO OUTFILE', 'jsp_shell_reverse_tcp'],
        'tools.html': ['feroxbuster', 'ffuf', 'whatweb', 'raft-medium-directories'],
    },
    'creds-card.html': {
        'credentials.html': ['-m 1800', 'best66', 'keepass2john', 'office2john', 'hashcat --identify', '34300'],
        'nxc-modules.html': ['--dpapi', '--gmsa'],
    },
    'lpe-card.html': {},
    'ad-creds-card.html': {
        'credential-workflows.html': ['-d "$DOM"', 'nxc smb "$IP"'],
    },
    'host-creds-card.html': {
        'credential-workflows.html': ['--local-auth', 'nxc smb "$IP"'],
    },
    'access-card.html': {},
    'scripts-card.html': {},
    'transfer-card.html': {},
    'database-card.html': {},
}

# (regex, why it is wrong, files where it is legitimately allowed)
REGRESSIONS = [
    (r'certipy-ad(?=[a-z]|--)', 'certipy-ad glued to its subcommand (needs a space)', ()),
    (r'(?<![-\w])GodPotato\.exe', 'the release binary is GodPotato-NET4.exe (or -NET2/-NET35)', ()),
    (r'-M\s+(?:dpapi|gmsa)\b', 'not NetExec modules; use the --dpapi / --gmsa flags', ()),
    (r'--shares READ,WRITE', 'matches only shares that are both readable AND writable', ('transfers.html',)),
    (r'responder -I \S+(?![^\n<]*-A)', 'Responder without -A poisons LLMNR/NBT-NS/mDNS (exam-prohibited)', ()),
    (r'xdotool -display', 'xdotool reads the display from $DISPLAY', ()),
    (r'hashcat[^\n]{0,80}\b6\.2\+|\(6\.2\+\)|Since 6\.2 ', 'hashcat autodetect arrived in 6.2.2', ()),
    (r"'\$DOM/", "single quotes stop $DOM expanding; use double quotes", ()),
]
REGRESS_SKIP = re.compile(r'^report-')          # write-ups record what was actually run


def read(path):
    with open(path, encoding='utf-8') as f:
        return f.read()


def text(src):
    return html.unescape(re.sub(r'<[^>]+>', '', src))


def norm(s):
    return re.sub(r'\s+', ' ', text(s)).strip()


def static_ids(src):
    return set(re.findall(r'\s(?:id|name)="([^"]+)"', src))


# ---- checklist mirror ------------------------------------------------------------------------
TAG = {'': '', 'core': '<span class="tag core">CORE</span>', 'care': '<span class="tag care">CHECK</span>',
       'ban': '<span class="tag ban">BANNED</span>', 'ok': '<span class="tag ok">OFFSEC-NAMED</span>'}


def stable_id(phase, step):
    """Port of cheatsheet.html stableId(): FNV-1a over phase + U+241F + title (tags stripped)."""
    if phase == 'AD' and step == 'Match NetExec secret collection to the required rights':
        step = 'Dump secrets with NetExec only where you are admin'
    h = 2166136261
    for ch in phase + '\u241f' + re.sub(r'<[^>]+>', '', step):
        code = ord(ch)
        if code > 0xFFFF:                     # JS charCodeAt(0) on a code point = high surrogate
            code = 0xD800 + ((code - 0x10000) >> 10)
        h = ((h ^ code) * 16777619) & 0xFFFFFFFF
    digits, s = '0123456789abcdefghijklmnopqrstuvwxyz', ''
    while True:
        h, r = divmod(h, 36)
        s = digits[r] + s
        if not h:
            break
    return re.sub(r'[^a-z0-9]+', '-', phase.lower()).strip('-') + '-' + s


def checklist_items():
    return [json.loads(l.strip().rstrip(',')) for l in read('cheatsheet.html').splitlines()
            if l.strip().startswith('["')]


def render_static(phase, title, body, tag):
    iid = stable_id(phase, title)
    return (f'<div class="static-check" id="checklist-{iid}"><input type="checkbox" id="static-{iid}"><div>'
            f'<label for="static-{iid}">{title}</label>{TAG[tag]}<p class="note">{body}</p></div></div>')


STATIC_ITEM = re.compile(r'<div class="static-check" id="checklist-([^"]+)">.*?</div></div>', re.S)


def check_checklist(fix):
    problems, src = [], read('checklist-static.html')
    have = {m.group(1): m for m in STATIC_ITEM.finditer(src)}
    want = [(stable_id(p, t), render_static(p, t, b, g), t) for p, t, b, g in checklist_items()]
    wanted_ids = {i for i, _, _ in want}
    for iid, block, title in want:
        if iid not in have:
            problems.append(f'checklist-static.html: missing item "{title}"')
        elif norm(have[iid].group(0)) != norm(block):   # compare what a reader sees, not markup
            problems.append(f'checklist-static.html: stale text for "{title}"')
    for iid in have:
        if iid not in wanted_ids:
            problems.append(f'checklist-static.html: item checklist-{iid} no longer in cheatsheet.html')
    if fix and problems:
        def item_rx(iid):
            return re.compile(r'<div class="static-check" id="checklist-' + re.escape(iid) + r'">.*?</div></div>', re.S)
        out, prev_end = src, None
        for iid, block, _ in want:
            m = item_rx(iid).search(out)
            if m:
                out = out[:m.start()] + block + out[m.end():]
                prev_end = m.start() + len(block)
            elif prev_end is not None:          # insert right after the previous item
                out = out[:prev_end] + block + out[prev_end:]
                prev_end += len(block)
        for iid in have:
            if iid not in wanted_ids:
                out = item_rx(iid).sub('', out)
        with open('checklist-static.html', 'w', encoding='utf-8') as f:
            f.write(out)
        return [f'(fixed) {p}' for p in problems], True
    return problems, False


# ---- recognition mirror ----------------------------------------------------------------------
RECIPE_FIELDS = ('sig', 'nxt', 'gate', 'verify', 'expected', 'failure', 'context', 'cmd')


def recipes():
    src = read('recipes.js')
    return json.loads(src[src.index('['):src.rindex(']') + 1])


def check_recognize():
    problems, src = [], read('recognition-static.html')
    arts = {m.group(1): norm(m.group(2)) for m in
            re.finditer(r'<article class="panel static-pattern" id="([^"]+)"[^>]*>(.*?)</article>', src, re.S)}
    recs = recipes()
    for r in recs:
        art = arts.get(r['id'])
        if art is None:
            problems.append(f'recognition-static.html: missing pattern {r["id"]}')
            continue
        for k in RECIPE_FIELDS:
            v = r.get(k)
            if v and norm(html.escape(v, quote=False)) not in art and norm(v) not in art:
                problems.append(f'recognition-static.html: {r["id"]} field "{k}" differs from recipes.js')
    for i in set(arts) - {r['id'] for r in recs}:
        problems.append(f'recognition-static.html: pattern {i} no longer in recipes.js')
    return problems


# ---- regressions -----------------------------------------------------------------------------
def check_regressions():
    problems = []
    for path in sorted(glob.glob('*.html')) + ['recipes.js']:
        if REGRESS_SKIP.match(path):
            continue
        body = text(read(path))
        for rx, why, allowed in REGRESSIONS:
            if path in allowed:
                continue
            for m in re.finditer(rx, body):
                line = body.count('\n', 0, m.start()) + 1
                problems.append(f'{path}: "{m.group(0)}" ({why}) near text line {line}')
    return problems


# ---- links, search records, search routes ----------------------------------------------------
def all_ids():
    ids = {p: static_ids(read(p)) for p in glob.glob('*.html')}
    ids['cheatsheet.html'] |= {'checklist-' + stable_id(p, t) for p, t, _, _ in checklist_items()}
    ids['cheatsheet.html'] |= {'checklist-phase-' + re.sub(r'[^a-z0-9]+', '-', p.lower()).strip('-')
                               for p, _, _, _ in checklist_items()}
    ids['recognize.html'] |= {r['id'] for r in recipes()}
    return ids


def check_links():
    problems, ids = [], all_ids()
    for page in sorted(ids):
        for href in re.findall(r'href="([^"]+)"', read(page)):
            if re.match(r'^(https?:|mailto:|javascript:|data:|#$)', href):
                continue
            target, _, anchor = href.partition('#')
            target = target.split('?')[0] or page
            if not os.path.exists(target):
                problems.append(f'{page}: link to missing file {href}')
            elif anchor and target in ids and html.unescape(anchor) not in ids[target]:
                problems.append(f'{page}: link to missing anchor {href}')
    src = read('search-index.js')
    for rec in json.loads(src[src.index('['):src.rindex(']') + 1]):
        a = rec.get('anchor', '')
        if rec['file'] not in ids:
            problems.append(f'search-index.js: record for missing file {rec["file"]}')
        elif a and a != 'main-content' and a not in ids[rec['file']]:
            problems.append(f'search-index.js: {rec["file"]}#{a} does not exist')
    for key, route in re.findall(r"'([^']+)':'([\w.-]+\.html#[^']+)'", read('scope.js')):
        f, _, a = route.partition('#')
        if f not in ids or a not in ids[f]:
            problems.append(f"scope.js: search route '{key}' -> {route} does not resolve")
    return problems


# ---- cards -----------------------------------------------------------------------------------
def check_cards():
    problems = []
    for card, sources in PINNED.items():
        card_text = text(read(card))
        for source, tokens in sources.items():
            source_text = text(read(source))
            for token in tokens:
                if token not in card_text:
                    problems.append(f'{card}: pinned token missing from card: {token!r}')
                if token not in source_text:
                    problems.append(f'{card}: {source} no longer contains {token!r} - re-check the card')
    return problems


# ---- "When stuck" index (cheatsheet.html + checklist-static.html) ------------------------------
# Pointers only. Each label is the target section's own heading, read at build time, so the
# index never carries text of its own that could drift from the page it points to.
STUCK_INDEX = [
    ('Any phase', ['enumeration.html#stuck', 'chains.html#chain-stuck', 'workflows.html',
                   'output.html#reading-contract', 'enumeration.html#niche']),
    ('Web', ['web-manual.html#stuck', 'web-card.html#route']),
    ('Shells &amp; transfers', ['shell-card.html#no-callback', 'chains.html#shell-bind-fallback',
                                'tools.html#shells-and-transfer-writable-directories',
                                'transfers.html#nav-choose-the-least-fragile-route', 'transfers.html#nav-http-download-fallbacks']),
    ('Privilege escalation', ['privesc.html#linux-privilege-escalation-manual-fallback',
                              'privesc.html#windows-privilege-escalation-manual-fallback', 'lpe-card.html']),
    ('Credentials', ['credentials.html#credential-attacks-identify-first', 'creds-card.html#win-live']),
    ('Pivoting', ['pivot-card.html#no-access', 'pivoting.html#hop-case']),
    ('Active Directory', ['enumeration.html#ad-fallback', 'enumeration.html#nav-smb-rpc-manual-fallback',
                          'ad.html#nav-always-verify', 'nxc-modules.html#nav-lsassy-under-pressure']),
]
STUCK_RX = re.compile(r'<!-- stuck-index -->.*?<!-- /stuck-index -->', re.S)
STUCK_PAGES = {   # page -> text the block is inserted after on first --fix
    'cheatsheet.html': 'for the commands you retype and the exam red-lines, use the <a href="exam.html">Exam card</a>.</p>',
    'checklist-static.html': '<a href="exam.html#redlines">Exam restrictions</a>.</p>',
}


def heading(href):
    page, _, anchor = href.partition('#')
    src = read(page)
    m = (re.search(r'<(\w+)[^>]*\bid="' + re.escape(anchor) + r'"[^>]*>(.*?)</\1>', src, re.S) if anchor
         else re.search(r'<h1[^>]*>(.*?)</h1>', src, re.S))
    if not m:
        return None
    inner = re.sub(r'<span class="tag[^"]*"[^>]*>.*?</span>', '', m.group(m.lastindex), flags=re.S)  # drop badges
    return html.escape(norm(inner), quote=False)


def render_stuck():
    rows, missing = [], []
    for group, hrefs in STUCK_INDEX:
        links = []
        for href in hrefs:
            label = heading(href)
            if label is None:
                missing.append(href)
                continue
            links.append(f'<a href="{href}">{label}</a>')
        rows.append(f'<li><strong>{group}:</strong> ' + ' · '.join(links) + '</li>')
    block = ('<!-- stuck-index --><section class="checklist-recovery" id="stuck-index" data-reveal-details="" aria-labelledby="stuck-index-title">'
             '<details><summary>When stuck · diagnostic routes</summary><div class="page-help-body">'
             '<h2 id="stuck-index-title">When stuck</h2><p class="note">Pointers to this site\'s own fallback '
             'and diagnostic sections; each label is that section\'s heading.</p><ul>' + ''.join(rows) +
             '</ul></div></details></section><!-- /stuck-index -->')
    return block, missing


def check_stuck(fix):
    problems, fixed = [], []
    block, missing = render_stuck()
    problems += [f'stuck index: target {h} has no heading/anchor' for h in missing]
    for page, after in STUCK_PAGES.items():
        src = read(page)
        m = STUCK_RX.search(src)
        if m and m.group(0) == block:
            continue
        msg = f'{page}: "When stuck" index ' + ('out of date' if m else 'missing')
        if fix and not missing:
            if m:
                src = src[:m.start()] + block + src[m.end():]
            elif src.count(after) == 1:
                src = src.replace(after, after + block)
            else:
                problems.append(msg + ' (no insertion point found)')
                continue
            with open(page, 'w', encoding='utf-8') as f:
                f.write(src)
            fixed.append(f'(fixed) {msg}')
        else:
            problems.append(msg)
    n = len(checklist_items())
    src = read('checklist-static.html')
    m = re.search(r'All (\d+) items', src)
    if m and int(m.group(1)) != n:
        if fix:
            with open('checklist-static.html', 'w', encoding='utf-8') as f:
                f.write(src.replace(m.group(0), f'All {n} items', 1))
            fixed.append(f'(fixed) checklist-static.html: lede said {m.group(1)} items, now {n}')
        else:
            problems.append(f'checklist-static.html: lede says {m.group(1)} items but there are {n}')
    return problems + fixed


# ---- stuck-notes.html: your own notes, with the same pointers per group ----------------------
NOTES = 'stuck-notes.html'


def group_slug(group):
    return re.sub(r'[^a-z0-9]+', '-', html.unescape(group).lower()).strip('-')


def render_pointers(group, hrefs):
    links = [f'<a href="{h}">{heading(h)}</a>' for h in hrefs if heading(h) is not None]
    slug = group_slug(group)
    return (f'<!-- stuck-pointers:{slug} --><p class="note"><strong>Site sections:</strong> '
            + ' · '.join(links) + f'</p><!-- /stuck-pointers:{slug} -->')


def check_notes(fix):
    if not os.path.exists(NOTES):
        return [f'{NOTES}: missing']
    problems, src, changed = [], read(NOTES), False
    for group, hrefs in STUCK_INDEX:
        slug, want = group_slug(group), render_pointers(group, hrefs)
        rx = re.compile(rf'<!-- stuck-pointers:{slug} -->.*?<!-- /stuck-pointers:{slug} -->', re.S)
        m = rx.search(src)
        if not m:
            problems.append(f'{NOTES}: no section for "{html.unescape(group)}"')
        elif m.group(0) != want:
            if fix:
                src, changed = src[:m.start()] + want + src[m.end():], True
                problems.append(f'(fixed) {NOTES}: pointers for "{html.unescape(group)}" refreshed')
            else:
                problems.append(f'{NOTES}: pointers for "{html.unescape(group)}" out of date')
    if changed:
        with open(NOTES, 'w', encoding='utf-8') as f:
            f.write(src)
    return problems


# ---- quality baseline ------------------------------------------------------------------------
BASELINE = 'quality-baseline.json'


def check_topic_navigation():
    """A section must be discoverable without already knowing its search term."""
    import importlib.util
    from pathlib import Path
    spec = importlib.util.spec_from_file_location('topic_indexer', Path(__file__).with_name('build-search-index.py'))
    idx = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(idx)
    problems = []
    for file in sorted(glob.glob('*.html')):
        parser = idx.Parser(); parser.feed(read(file))
        directory = next((n for n in parser.nodes if n.attrs.get('id') == 'topic-directory'), None)
        if directory is None:
            continue
        links = [n for n in parser.nodes if n.tag == 'a' and idx.ancestor(n, directory)]
        targets = {n.attrs.get('href'): n for n in links}
        summary = next((n for n in directory.children if isinstance(n, idx.Node) and n.tag == 'summary'), None)
        count = next((n for n in summary.children if isinstance(n, idx.Node) and n.tag == 'span'), None) if summary else None
        if count is None or count.label() != str(len(links)):
            problems.append(f'{file}: static topic count does not match {len(links)} directory entries')
        for node in parser.nodes:
            anchor = node.attrs.get('id')
            if node.tag != 'h2' or not anchor or not idx.main_for(node):
                continue
            # This generated checklist index owns separate navigation/mirror checks.
            if (file, anchor) == ('cheatsheet.html', 'stuck-index-title'):
                continue
            link = targets.get('#' + anchor)
            if link is None:
                problems.append(f'{file}#{anchor}: section missing from topic directory')
            elif 'topic-major' not in link.parent.attrs.get('class', '').split():
                problems.append(f'{file}#{anchor}: section incorrectly classified as a minor topic')
    return problems


def metrics(sections):
    pages = sorted(glob.glob('*.html'))
    maturity = {}
    for p in pages:
        m = re.search(r'data-maturity="([A-Z_-]+)"', read(p))
        maturity[m.group(1) if m else 'NONE'] = maturity.get(m.group(1) if m else 'NONE', 0) + 1
    src = read('search-index.js')
    notes = read(NOTES) if os.path.exists(NOTES) else ''
    filled = sum(1 for row in re.findall(r'<tr class="note-row">(.*?)</tr>', notes, re.S)
                 if norm(row))
    return {
        'problems': {name: len([p for p in probs if not p.startswith('(fixed)')]) for name, probs in sections},
        'pages': len(pages),
        'maturity': dict(sorted(maturity.items())),
        'checklist_items': len(checklist_items()),
        'recognition_patterns': len(recipes()),
        'search_records': len(json.loads(src[src.index('['):src.rindex(']') + 1])),
        'search_routes': len(re.findall(r"'[^']+':'[\w.-]+\.html#[^']+'", read('scope.js'))),
        'pinned_card_tokens': sum(len(t) for s in PINNED.values() for t in s.values()),
        'regression_rules': len(REGRESSIONS),
        'stuck_pointers': sum(len(h) for _, h in STUCK_INDEX),
        'stuck_notes_filled_rows': filled,
    }


def compare(now):
    if not os.path.exists(BASELINE):
        return
    base = json.loads(read(BASELINE))['metrics']
    print(f'vs {BASELINE} ({json.loads(read(BASELINE))["date"]}):')
    for k, v in now.items():
        b = base.get(k)
        if isinstance(v, dict):
            for kk, vv in v.items():
                bb = (b or {}).get(kk, 0)
                if vv != bb:
                    print(f'  {k}.{kk}: {bb} -> {vv}')
        elif v != b:
            print(f'  {k}: {b} -> {v}')


def main():
    fix = '--fix' in sys.argv[1:]
    checklist, fixed = check_checklist(fix)
    stuck = check_stuck(fix) + check_notes(fix)
    fixed = fixed or any(p.startswith('(fixed)') for p in stuck)
    sections = [('cards', check_cards()), ('checklist', checklist), ('stuck', stuck), ('recognize', check_recognize()),
                ('regress', check_regressions()), ('links', check_links()), ('topics', check_topic_navigation())]
    failed = 0
    for name, probs in sections:
        real = [p for p in probs if not p.startswith('(fixed)')]
        failed += len(real)
        for p in probs:
            print(f'[{name}] {p}')
        print(f'{name}: {len(real)} problem(s)')
    if fixed:
        print('Files were rewritten by --fix; review the diff and commit it.')
    now = metrics(sections)
    if '--baseline' in sys.argv[1:]:
        import datetime
        import subprocess
        commit = subprocess.run(['git', 'rev-parse', '--short', 'HEAD'], capture_output=True, text=True).stdout.strip()
        audits = json.loads(read(BASELINE)).get('audits', []) if os.path.exists(BASELINE) else []   # keep the log
        with open(BASELINE, 'w', encoding='utf-8') as f:
            json.dump({'date': datetime.date.today().isoformat(), 'commit': commit, 'metrics': now, 'audits': audits},
                      f, indent=1, ensure_ascii=False)
            f.write('\n')
        print(f'wrote {BASELINE}')
    else:
        compare(now)
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(main())
