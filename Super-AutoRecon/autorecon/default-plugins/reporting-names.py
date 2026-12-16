from autorecon.plugins import Report
import glob, os, re

# Local addition. Offline: reads only what the other plugins already saved.
# Collects the names a scan leaks, so they are in one place instead of spread over 50 files:
#   * hostnames / domains  (TLS certificates, SMB and RDP NTLM info, LDAP, redirects, page links)
#   * e-mail addresses     (pages, banners)
#   * account names        (RID cycling, anonymous LDAP, kerbrute, e-mail local parts)
# Output per target:
#   <target>/_names.md                  summary with ready /etc/hosts lines
#   scans/_harvest_hostnames.txt        one per line
#   scans/_harvest_emails.txt           one per line
#   scans/_harvest_usernames.txt        one per line (input for a kerbrute rerun or for your users.txt)
# Sends nothing to the target.

NAME = r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?'
FQDN = NAME + r'(?:\.' + NAME + r')+'
HOST_PATTERNS = [
	('TLS certificate', re.compile(r'(?:commonName=|DNS:)(' + FQDN + r'|' + NAME + r')')),
	('NTLM / SMB info', re.compile(r'(?:DNS_Computer_Name|DNS_Domain_Name|DNS_Tree_Name|FQDN|DNS domain|Domain name|Forest name):\s*(' + FQDN + r')', re.I)),
	('Nmap service info', re.compile(r'(?:Domain|Host):\s*(' + FQDN + r')[,\s]')),
	('LDAP', re.compile(r'(?:dnsHostName|dNSHostName|ldapServiceName):\s*(' + FQDN + r')', re.I)),
	('redirect / link', re.compile(r'(?:Location:\s*|href=["\']|src=["\']|action=["\'])https?://(' + FQDN + r')', re.I)),
]
EMAIL = re.compile(r'\b([A-Za-z0-9][A-Za-z0-9._+-]{0,63})@(' + FQDN + r')\b')
# scheme://user:password@host -- userinfo, not an e-mail address.
URL_USERINFO = re.compile(r'://[^/\s@]{1,200}@')
NOT_HOSTS = re.compile(r'(?i)^(localhost|example\.(com|org|net)|nmap\.org|w3\.org|www\.w3\.org|schemas\..*|.*\.(png|jpe?g|gif|css|js|svg|ico|php|html?|txt|xml|json|woff2?)|.*github\.com|.*googleapis\.com|.*gstatic\.com|.*cloudflare\.com|.*jquery\.com|.*bootstrapcdn\.com|.*jsdelivr\.net|.*microsoft\.com|.*apache\.org|.*openssl\.org|.*php\.net|.*owasp\.org|.*cirt\.net|.*mozilla\.org|.*openssh\.com|.*libssh\.org|.*lysator\.liu\.se|.*ietf\.org|.*nginx\.(org|com)|.*portswigger\.net)$')
IPV4 = re.compile(r'^\d{1,3}(\.\d{1,3}){3}$')


def _read(path, cap=1_500_000):
	try:
		if os.path.getsize(path) > 8_000_000:
			return ''
		with open(path, errors='replace') as fh:
			return fh.read(cap)
	except OSError:
		return ''


def harvest(sd):
	hosts, emails, users = {}, {}, {}
	files = [f for f in glob.glob(os.path.join(sd, '**', '*'), recursive=True)
	         if os.path.isfile(f) and f.endswith(('.txt', '.html', '.xml', '.log'))
	         and not os.path.basename(f).startswith(('_harvest_', '_searchsploit', '_commands', '_manual_commands', '_errors'))
	         and 'feroxbuster' not in os.path.basename(f) and 'kerberos_format_candidates' not in f and 'vhosts_' not in f and 'subdomains_' not in f]
	for f in files:
		txt = _read(f)
		if not txt:
			continue
		# Drop userinfo from URLs before anything is extracted. An exposed .git/config, a scraped
		# page or an nmap NSE dump can carry a remote URL with an account and a secret in front of
		# the @ sign. The e-mail pattern below then reads "secret@host" as an address, putting a
		# password into _all_users.txt and _all_emails.txt as if it were an account -- a password
		# in a spraying list. Stripping the userinfo keeps the hostname, a real finding, and
		# discards the secret. (Spelling a full example here would be a credential-shaped literal
		# in plugin source, which sysreptor-push's screen matches; see http-git-recon.py.)
		txt = URL_USERINFO.sub('://', txt)
		rel = os.path.relpath(f, sd)
		for label, rx in HOST_PATTERNS:
			for m in rx.finditer(txt):
				h = m.group(1).strip('.').lower()
				if IPV4.match(h) or NOT_HOSTS.match(h) or len(h) < 3:
					continue
				hosts.setdefault(h, (label, rel))
		for m in EMAIL.finditer(txt):
			dom = m.group(2).lower()
			if NOT_HOSTS.match(dom) or re.search(r'\.(png|jpe?g|gif|css|js)$', dom):
				continue
			addr = m.group(1) + '@' + dom
			emails.setdefault(addr.lower(), rel)
			hosts.setdefault(dom, ('e-mail domain', rel))
			users.setdefault(m.group(1).lower(), 'e-mail local part (' + rel + ')')
	# a name cut off by a tool's column width (corp.loca vs corp.local) is dropped in favour of the full one
	for short in [h for h in hosts if any(o != h and o.startswith(h) and len(o) - len(h) <= 4 for o in hosts)]:
		hosts.pop(short, None)
	for short in [e for e in emails if any(o != e and o.startswith(e) for o in emails) or e.split('@', 1)[1] not in hosts]:
		emails.pop(short, None)
	# Hostnames seen ONLY in page links (href/src) are often CDNs, template vendors or social sites: keep them apart from
	# the hosts learned from certificates, NTLM, LDAP, banners and e-mail domains, which belong to the target.
	linkonly = {h: v for h, v in hosts.items() if v[0] == 'redirect / link' and not any(h.endswith('.' + a) or a.endswith('.' + h) or a == h for a, av in hosts.items() if av[0] != 'redirect / link')}
	for h in linkonly:
		hosts.pop(h, None)
	for pat, why in (('smb_rid_users.txt', 'RID cycling'), ('ldap_anonymous_usernames.txt', 'anonymous LDAP'), ('kerberos_valid_users.txt', 'kerbrute (confirmed)'), ('ident_users.txt', 'ident service owner'), ('finger_users.txt', 'finger (confirmed)'), ('wordpress_users.txt', 'WordPress user enumeration'), ('*_git_authors.txt', 'exposed .git reflog')):
		for f in glob.glob(os.path.join(sd, '**', pat), recursive=True):
			for l in _read(f).splitlines():
				if re.fullmatch(r'[A-Za-z0-9._$-]{1,64}', l.strip()):
					users[l.strip().lower()] = why      # a stronger source replaces "e-mail local part"
	for generic in ('info', 'admin', 'support', 'sales', 'contact', 'webmaster', 'noreply', 'no-reply', 'hello', 'postmaster', 'abuse', 'root'):
		if users.get(generic, '').startswith('e-mail'):
			users[generic] = users[generic] + ' — generic mailbox, low value'
	return hosts, emails, users, linkonly


class NamesReport(Report):

	def __init__(self):
		super().__init__()
		self.name = 'Names Harvest'
		self.slug = 'names-harvest'
		self.tags = ['default', 'safe', 'report', 'local-addition']

	async def run(self, targets):
		for target in targets:
			sd = target.scandir
			# How to refer to a file in the results directory from a report written in basedir:
			# 'scans/' in the stock layout, nothing at all when the two are the same directory.
			_rel = os.path.relpath(sd, target.basedir)
			sdp = '' if _rel == '.' else _rel.rstrip('/') + '/'

			if not os.path.isdir(sd):
				continue
			hosts, emails, users, linkonly = harvest(sd)
			for name, data in (('_harvest_hostnames.txt', sorted(hosts)), ('_harvest_emails.txt', sorted(emails)), ('_harvest_usernames.txt', sorted(users)), ('_harvest_link_hosts.txt', sorted(linkonly))):
				with open(os.path.join(sd, name), 'w') as fh:
					fh.write('\n'.join(data) + ('\n' if data else ''))
			ip = target.ip or target.address
			fq = sorted(h for h in hosts if '.' in h)
			single = sorted(h for h in hosts if '.' not in h)
			dcount = {}
			for h in fq:
				d = h.split('.', 1)[1] if h.count('.') >= 2 else h
				dcount[d] = dcount.get(d, 0) + (3 if hosts[h][0] in ('NTLM / SMB info', 'LDAP', 'TLS certificate') else 1)
			domains = [d for d, _ in sorted(dcount.items(), key=lambda kv: -kv[1])]
			L = [f'# Names leaked by {target.address}', '', 'Collected offline from saved AutoRecon output. Leads, not proof: confirm a name belongs to this host before relying on it.', '']
			L += ['## Hostnames and domains', '']
			L += [f'- `{h}` — {hosts[h][0]} (`{hosts[h][1]}`)' for h in fq + single] or ['- none found']
			if fq:
				L += ['', '### Ready /etc/hosts line (review, then add with sudo)', '', '```', f'{ip}  ' + ' '.join(fq[:8]), '```']
				L += ['', 'Rerun the name-dependent plugins once a domain is known:', '', '```bash']
				L += ['sudo autorecon ' + target.address + ' --global.domain ' + d for d in domains[:3]]
				L += ['```']
			if linkonly:
				L += ['', '### Hosts seen only in page links (probably third-party: CDNs, templates, social) — not in the hosts-file line', '']
				L += [f'- `{h}` (`{linkonly[h][1]}`)' for h in sorted(linkonly)[:20]]
			L += ['', '## E-mail addresses', '']
			L += [f'- `{e}` (`{emails[e]}`)' for e in sorted(emails)] or ['- none found']
			L += ['', '## Account names', '']
			L += [f'- `{u}` — {users[u]}' for u in sorted(users)] or ['- none found']
			if users:
				L += ['', f'All names, one per line: `{sdp}_harvest_usernames.txt` (append to your users file; rerun kerbrute with it).']
			with open(os.path.join(target.basedir, '_names.md'), 'w') as fh:
				fh.write('\n'.join(L) + '\n')
