from autorecon.plugins import Report
from autorecon.config import config
import glob, os, re
import xml.etree.ElementTree as ET

# Local addition. One page across ALL targets of the run: <output>/_overview.md.
# (File name starts with "zz" so it runs after the per-target reports it reads.)
#   * target matrix: hostname, OS/build, role, open TCP/UDP, web ports, coverage flags
#   * everything the run learned about names, merged: hosts-file block, _all_hostnames.txt,
#     _all_users.txt, _all_emails.txt (feed these to your users file and to kerbrute)
#   * cross-target observations: same web application on several hosts, same OS build, a domain
#     seen from hosts that were scanned without --global.domain
#   * _rerun_with_domain.sh: the exact re-runs to make once the domain is known (review, then run)
# Reads saved files only; no network traffic.


def _read(p, cap=400000):
	try:
		with open(p, errors='replace') as fh:
			return fh.read(cap)
	except OSError:
		return ''


def ports(sd):
	tcp, udp, names = set(), set(), {}
	for x in glob.glob(os.path.join(sd, 'xml', '*.xml')) + glob.glob(os.path.join(sd, 'udp-top100.xml')):
		try:
			root = ET.parse(x).getroot()
		except Exception:
			continue
		for p in root.iter('port'):
			st, sv = p.find('state'), p.find('service')
			if st is None or st.get('state') != 'open':
				continue
			n = int(p.get('portid'))
			(tcp if p.get('protocol') == 'tcp' else udp).add(n)
			if sv is not None and sv.get('name'):
				names[(p.get('protocol'), n)] = (sv.get('tunnel') + '/' if sv.get('tunnel') else '') + sv.get('name')
	return tcp, udp, names


def lines(path):
	return [l.strip() for l in _read(path).splitlines() if l.strip()]


def host_facts(base):
	t = _read(os.path.join(base, '_triage.md'))
	m = re.search(r'(?m)^- \*\*OS\*\*: ([^\n]+)', t)
	os_line = re.sub(r'\s*— host name.*$', '', m.group(1)) if m else ''
	m = re.search(r'host name `([^`]+)`', t)
	name = m.group(1) if m else ''
	m = re.search(r'lockout threshold \*\*([^*]+)\*\*', t)
	lock = m.group(1) if m else ''
	return os_line, name, lock


def web_titles(sd):
	out = {}
	for f in glob.glob(os.path.join(sd, 'tcp*', '*_curl.html')):
		if '_auth_' in f:
			continue
		m = re.search(r'(?is)<title[^>]*>(.*?)</title>', _read(f, 60000))
		port = re.search(r'tcp(\d+)', f)
		if m and port:
			out[int(port.group(1))] = re.sub(r'\s+', ' ', m.group(1)).strip()[:60]
	return out


def coverage_flags(base):
	t = _read(os.path.join(base, '_coverage.md'))
	flags = []
	if 'TCP SCAN SUSPECT' in t:
		flags.append('TCP scan suspect')
	m = re.search(r'Nonzero command errors: (\d+)', t)
	if m and int(m.group(1)) > 0:
		flags.append(f'{m.group(1)} command error(s)')
	m = re.search(r'Service-output warnings: (\d+)', t)
	if m and int(m.group(1)) > 0:
		flags.append(f'{m.group(1)} failed scan output(s)')
	if 'UDP not covered' in _read(os.path.join(base, '_triage.md')):
		flags.append('UDP not scanned')
	return flags


def invoked_with_domain(base, sd):
	# _commands.log is in the results directory, whatever it is called, and under --only-scans-dir
	# base is that same directory -- os.path.join(base, 'scans', ...) found nothing there.
	return '--global.domain' in _read(os.path.join(base, '_autorecon_invocations.txt')) or '--global.domain' in _read(os.path.join(sd, '_commands.log'), 20000)


class Overview(Report):

	def __init__(self):
		super().__init__()
		self.name = 'Engagement Overview'
		self.slug = 'engagement-overview'
		self.tags = ['default', 'safe', 'report', 'local-addition']

	async def run(self, targets):
		# With single-target mode the run owns one directory and target.basedir is it (and, under
		# --only-scans-dir, is the results folder); config['output'] would put this page outside it.
		outdir = targets[0].basedir if (config['single_target'] and targets) else config['output']
		rows, all_hosts, all_users, all_emails, hostlines, titles_by_host, builds, reruns, lockouts = [], {}, {}, {}, [], {}, {}, [], []
		for t in targets:
			sd, base = t.scandir, t.basedir   # basedir, not scandir's parent: the two are the same directory under --only-scans-dir
			if not os.path.isdir(sd):
				continue
			tcp, udp, names = ports(sd)
			os_line, hname, lock = host_facts(base)
			web = sorted(p for (pr, p), n in names.items() if pr == 'tcp' and ('http' in n or p in (80, 443, 8080, 8443)))
			role = 'Domain Controller' if ({88, 389} <= tcp or 3268 in tcp) else ('Windows' if 445 in tcp and 135 in tcp else ('Linux/Unix' if 22 in tcp and 445 not in tcp else ''))
			flags = coverage_flags(base)
			rows.append((t.address, hname, os_line, role, tcp, udp, web, flags))
			lockouts.append((t.address, lock))
			m = re.search(r'build (\d+)', os_line)
			if m:
				builds.setdefault(m.group(1), []).append(t.address)
			for p, title in web_titles(sd).items():
				titles_by_host.setdefault(title, []).append(f'{t.address}:{p}')
			hn = lines(os.path.join(sd, '_harvest_hostnames.txt'))
			for h in hn:
				all_hosts.setdefault(h, set()).add(t.address)
			if hn and '.' in ' '.join(hn):
				fq = [h for h in hn if '.' in h]
				hostlines.append(f'{t.ip or t.address}  ' + ' '.join(fq[:8]))
				dc = {}
				for h in fq:
					d = h.split('.', 1)[1] if h.count('.') >= 2 else h
					dc[d] = dc.get(d, 0) + 1
				doms = [d for d, _ in sorted(dc.items(), key=lambda kv: -kv[1])]
				if doms and not invoked_with_domain(base, sd):
					reruns.append(f'autorecon-exam {t.address} --global.domain {doms[0]}   # domain seen in: ' + ', '.join(fq[:4]))
			for u in lines(os.path.join(sd, '_harvest_usernames.txt')):
				all_users.setdefault(u, set()).add(t.address)
			for e in lines(os.path.join(sd, '_harvest_emails.txt')):
				all_emails.setdefault(e, set()).add(t.address)
		if not rows:
			return
		L = ['# Engagement overview', '', f'{len(rows)} target(s). Generated from saved AutoRecon output only; per-target detail is in each `<IP>/_triage.md`.', '',
		     '## Targets', '', '| Target | Host name | OS | Role | TCP open | UDP open | Web ports | Coverage |', '|---|---|---|---|---|---|---|---|']
		for ip, hname, os_line, role, tcp, udp, web, flags in rows:
			tl = ', '.join(map(str, sorted(tcp)[:14])) + (f' … ({len(tcp)})' if len(tcp) > 14 else '')
			L.append(f'| `{ip}` | {hname or "—"} | {os_line or "—"} | {role or "—"} | {tl or "—"} | {", ".join(map(str, sorted(udp))) or "—"} | {", ".join(map(str, web)) or "—"} | {"; ".join(flags) or "ok"} |')
		L += ['', '## Cross-target observations', '']
		obs = []
		GENERIC = re.compile(r'(?i)^(not found|404|403|forbidden|index of|welcome|home|login|iis windows server|apache2 .* default page|test page|it works!?|default web site|site not found|bad request|unauthorized|error|untitled|document)$')
		for title, where in titles_by_host.items():
			distinct_hosts = {w.split(':')[0] for w in where}
			if len(distinct_hosts) > 1 and title and not GENERIC.match(title.strip()):
				obs.append(f'- The same web application title "{title}" is served on {", ".join(where)}: one foothold technique or one set of credentials may apply to all of them.')
		for b, where in builds.items():
			if len(where) > 1:
				obs.append(f'- Hosts {", ".join(where)} share Windows build {b}: the same patch level, so a local privilege-escalation path found on one is worth testing on the others.')
		dcs = [r[0] for r in rows if r[3] == 'Domain Controller']
		members = [r[0] for r in rows if r[3] == 'Windows']
		if dcs and members:
			obs.append(f'- Domain controller(s) {", ".join(dcs)} with member host(s) {", ".join(members)}: every local-administrator password or hash recovered on a member must be tested against the DC as the domain Administrator, and every domain credential against every member (see the duress card, block 2).')
		if len([r for r in rows if r[3] == 'Linux/Unix']) >= 1 and (dcs or members):
			obs.append('- Mixed Linux and Windows estate: passwords recovered from Linux configuration files are frequently reused for Windows accounts of the same person.')
		for ip, lock in lockouts:
			if lock:
				obs.append(f'- `{ip}` lockout threshold: {lock}' + (' — no lockout policy' if re.match(r'(?i)none|0$', lock) else ' — keep guesses per account below this per observation window'))
		L += obs or ['- none beyond the per-target reports']
		L += ['', '## Names learned across the run', '']
		if hostlines:
			L += ['Hosts-file block (review, then `sudo tee -a /etc/hosts`):', '', '```'] + hostlines + ['```', '']
		L += [f'- {len(all_hosts)} hostname(s)/domain(s) → `_all_hostnames.txt`', f'- {len(all_users)} account name(s) → `_all_users.txt` (append to your users file; rerun kerbrute with it)', f'- {len(all_emails)} e-mail address(es) → `_all_emails.txt`']
		if all_users:
			L += ['', '| Account | Seen on |', '|---|---|'] + [f'| `{u}` | {", ".join(sorted(w))} |' for u, w in sorted(all_users.items())[:60]]
		if reruns:
			L += ['', '## Re-runs to make now that a domain is known', '', 'These targets were scanned without `--global.domain`; the Kerberos, DNS and virtual-host plugins only run with it. Reviewed commands are in `_rerun_with_domain.sh`.', '', '```bash'] + reruns + ['```']
			with open(os.path.join(outdir, '_rerun_with_domain.sh'), 'w') as fh:
				fh.write('#!/bin/sh\n# Generated by the engagement-overview report. REVIEW each line (domain spelling!) before running; remove lines you do not want.\nset -e\n' + '\n'.join(reruns) + '\n')
			os.chmod(os.path.join(outdir, '_rerun_with_domain.sh'), 0o755)
		for name, data in (('_all_hostnames.txt', sorted(all_hosts)), ('_all_users.txt', sorted(all_users)), ('_all_emails.txt', sorted(all_emails))):
			with open(os.path.join(outdir, name), 'w') as fh:
				fh.write('\n'.join(data) + ('\n' if data else ''))
		with open(os.path.join(outdir, '_overview.md'), 'w') as fh:
			fh.write('\n'.join(L) + '\n')
