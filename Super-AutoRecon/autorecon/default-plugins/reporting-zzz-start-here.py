#!/usr/bin/env python3
# Local addition 2026-12-10. A finished scan leaves ~56 entries in one flat directory. Sorted
# alphabetically that puts _all_emails.txt first and _triage.md four fifths of the way down, so the
# listing's first impression is noise and nothing says where to begin.
#
# This plugin:
#   * files the reports and deliverables into numbered folders, in reading order;
#   * writes 00-START-HERE.md, which sorts above them and says what is where.
#
# The zzz in the filename is cosmetic. Report plugins are NOT serialised: main.py sorts them by
# priority and then create_task()s them all together, and every report plugin carries the default
# priority of 1, so this one races the other thirteen rather than following them. What makes the
# move safe is that run() below contains no await, so it is atomic against the other report tasks,
# and that _sort is idempotent, so the final all-targets pass can re-file whatever the per-target
# pass left. KEEP run() FREE OF AWAIT -- one await and another report can read a path mid-move.
#
# Per-service directories (tcp443/, udp161/), xml/ and the operator's own notes.txt / local.txt /
# proof.txt are left where they are: the first two are the evidence, the last three are yours.
# Safe to move things here because the consumers do not depend on the flat layout --
# sysreptor-push searches recursively, and autorecon-exam's _triage.md reference is [ -f ] guarded.

import os
import re

from autorecon.config import config
from autorecon.plugins import Report

# folder -> (what it holds, [files]). Numbered so the folders themselves sort in reading order.
LAYOUT = [
	('01-triage', 'start here: services, leads, and what to run by hand',
	 ['_triage.md', '_manual_commands.txt', '_overview.md']),
	('02-coverage', 'what was checked, what is thin, and whether the evidence agrees',
	 ['_coverage.md', '_coverage.json', '_service_check_ledger.md', '_service_check_ledger.json',
	  '_evidence_consistency.md', '_evidence_consistency.json', '_host_identity_evidence.md',
	  '_host_identity_evidence.json', '_import_preflight.md', '_import_preflight.json',
	  '_run_comparison.md', '_run_comparison.json']),
	('03-names', 'hostnames, usernames and e-mail addresses harvested from the output',
	 ['_all_users.txt', '_all_hostnames.txt', '_all_emails.txt', '_names.md',
	  '_harvest_usernames.txt', '_harvest_hostnames.txt', '_harvest_emails.txt',
	  '_harvest_link_hosts.txt']),
	('04-scans', 'the port scans themselves, and version-matched exploit candidates',
	 ['_full_tcp_nmap.txt', '_quick_tcp_nmap.txt', '_custom_ports_tcp_nmap.txt',
	  '_top_100_udp_nmap.txt', '_custom_ports_udp_nmap.txt', '_searchsploit_versions.txt']),
	('05-report', 'SysReptor import payloads and the tool citations for the appendix',
	 ['_sysreptor.md', '_sysreptor.json', '_sysreptor_overview.md', '_sysreptor_overview.json',
	  '_tools_used.md', 'report.md']),
	('06-provenance', 'every command as run, and how this scan was invoked',
	 ['_commands.log', '_autorecon_invocations.txt', '_run_manifest.json', '_patterns.log',
	  '_rerun_with_domain.sh', '_errors.log']),
]

KEEP = ('notes.txt', 'local.txt', 'proof.txt', 'xml', '00-START-HERE.md')

ORDER_NOTE = [
	('01-triage/_triage.md', 'open services, product versions and the leads drawn from them'),
	('01-triage/_manual_commands.txt', 'what AutoRecon deliberately did not run: review, then run what you choose'),
	('01-triage/_overview.md', 'every target in one table; names and observations seen across hosts'),
	('02-coverage/_service_check_ledger.md', 'per service: what was checked and what the artifact actually proves'),
	('02-coverage/_coverage.md', 'ports with little or no enumeration, and failed scan outputs worth re-running'),
]


def _svc_table(scandir):
	"""Port -> service, lifted from _triage.md so this page needs no second source of truth."""
	rows = []
	path = os.path.join(scandir, '01-triage', '_triage.md')
	if not os.path.isfile(path):
		path = os.path.join(scandir, '_triage.md')
	try:
		with open(path, errors='replace') as fh:
			inside = False
			for line in fh:
				if line.startswith('## Open services'):
					inside = True
					continue
				if inside:
					if line.startswith('##'):
						break
					m = re.match(r'\|\s*(\d+)/(tcp|udp)\s*\|\s*([^|]*)\|\s*([^|]*)\|', line)
					if m:
						rows.append((int(m.group(1)), m.group(2), m.group(3).strip(), m.group(4).strip()))
	except OSError:
		pass
	return rows


class StartHere(Report):

	def __init__(self):
		super().__init__()
		self.name = 'Start Here Index'
		self.slug = 'start-here'
		self.tags = ['default', 'safe', 'report', 'local-addition']

	async def run(self, targets):
		for t in targets:
			try:
				scandir = t.scandir
				if os.path.isdir(scandir):
					moved = self._sort(scandir)
					self._index(scandir, t.address, moved)
			except Exception as e:
				# Tidying is never worth failing a scan over.
				print(f'[!] start-here: {t.address}: {e.__class__.__name__}: {e}')

	def _sort(self, scandir):
		"""Move the reports and deliverables into their folders. Idempotent; per-service dirs untouched."""
		moved = {}
		for folder, _, files in LAYOUT:
			here = []
			for name in files:
				src = os.path.join(scandir, name)
				if not os.path.exists(src):
					dst_existing = os.path.join(scandir, folder, name)
					if os.path.exists(dst_existing):
						here.append(name)        # already filed by an earlier run
					continue
				dest_dir = os.path.join(scandir, folder)
				os.makedirs(dest_dir, exist_ok=True)
				try:
					os.replace(src, os.path.join(dest_dir, name))
					here.append(name)
				except OSError:
					pass                          # leave it where it is rather than lose it
			if here:
				moved[folder] = here
		return moved

	def _index(self, scandir, address, moved):
		present = set(os.listdir(scandir))
		P = [f'# Start here — {address}', '',
		     'Index of this scan directory, in reading order. Generated from saved output; '
		     'it contacts nothing and proves nothing on its own.', '']

		svcs = _svc_table(scandir)
		if svcs:
			P += [f'## Open services ({len(svcs)})', '',
			      '| Port | Service | Product / version | Files |', '|---|---|---|---|']
			for port, proto, name, prod in sorted(svcs):
				d = f'{proto}{port}'
				full = os.path.join(scandir, d)
				n = len(os.listdir(full)) if os.path.isdir(full) else 0
				P.append(f'| {port}/{proto} | {name} | {prod} | ' +
				         (f'`{d}/` ({n})' if n else '**none**') + ' |')
			P += ['', 'A service with **none** got no plugin output, and one with only a banner is '
			      'barely more: enumerate it by hand before ruling it out.', '']

		P += ['## Read in this order', '']
		for rel, why in ORDER_NOTE:
			if os.path.isfile(os.path.join(scandir, rel)):
				P.append(f'- `{rel}` — {why}')
		P += ['']

		P += ['## Folders', '']
		for folder, what, _ in LAYOUT:
			if folder in moved:
				P.append(f'- **`{folder}/`** — {what}')
				P.append('  - ' + ', '.join(f'`{f}`' for f in moved[folder]))
		ports = sorted(d for d in present if re.fullmatch(r'(tcp|udp)\d+', d))
		if ports:
			P += ['', '## Per-service output', '', '- ' + ', '.join(f'`{d}/`' for d in ports)]
		mine = [f for f in ('notes.txt', 'local.txt', 'proof.txt') if f in present]
		if mine:
			P += ['', '## Left at the top for you', '',
			      '- ' + ', '.join(f'`{f}`' for f in mine) + ' — your own working files, and `xml/`, the raw nmap XML.']

		stray = sorted(f for f in present
		               if f not in KEEP and not re.fullmatch(r'(tcp|udp)\d+', f)
		               and not re.fullmatch(r'0[1-6]-[a-z]+', f))
		if stray:
			P += ['', '## Not filed', '', '- ' + ', '.join(f'`{f}`' for f in stray) +
			      ' — left in place; this index did not recognise them.']
		P += ['']

		out = os.path.join(scandir, '00-START-HERE.md')
		tmp = out + '.tmp'
		with open(tmp, 'w', encoding='utf-8') as fh:
			fh.write('\n'.join(P) + '\n')
		os.replace(tmp, out)
