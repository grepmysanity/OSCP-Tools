from autorecon.plugins import Report
import glob, os, re, shutil, subprocess
import xml.etree.ElementTree as ET
import asyncio

# Added 2026-11-04 (local exam prep). Offline only: reads the Nmap XML that AutoRecon
# already wrote and asks the local Exploit-DB copy for matching product/version entries.
# It sends nothing to the target and runs no exploit. Results are LEADS to read and
# verify by hand (version match, prerequisites, OS), not findings.
#
# Reworked: `searchsploit --nmap` matched on product NAMES, so every Windows host
# produced dozens of generic "Microsoft Windows RPC" rows. Now only services for
# which Nmap recorded a VERSION are looked up, by "product version" and then
# "product major.minor"; services without a version are listed as skipped.
#
# Output per target:  <target>/scans/_searchsploit_versions.txt
# Fallback if this plugin is missing/disabled:
#   searchsploit --disable-colour --nmap results/<ip>/scans/xml/_full_tcp_nmap.xml

MAX_ROWS = 25

def services(xmls):
	"""{(product, version): [port/proto, ...]} for every open port with a product and a version."""
	found, skipped = {}, []
	for x in xmls:
		try:
			root = ET.parse(x).getroot()
		except (ET.ParseError, OSError):
			continue
		for p in root.iter('port'):
			st, sv = p.find('state'), p.find('service')
			if st is None or sv is None or st.get('state') != 'open':
				continue
			tag = f"{p.get('portid')}/{p.get('protocol')}"
			product, version = (sv.get('product') or '').strip(), (sv.get('version') or '').strip()
			if product and re.search(r'\d', version):
				found.setdefault((product, version), [])
				if tag not in found[(product, version)]:
					found[(product, version)].append(tag)
			elif tag not in skipped:
				skipped.append(tag + ((' ' + product) if product else ''))
	return found, skipped

def queries(product, version):
	"""Most specific first. 'Apache httpd' 2.4.58 -> 'Apache httpd 2.4.58', 'Apache 2.4.58', 'Apache httpd 2.4', 'Apache 2.4'."""
	ver = re.match(r'[0-9]+(?:\.[0-9]+)*', version.lstrip('vV'))
	if not ver:
		return []
	full = ver.group(0)
	short = '.'.join(full.split('.')[:2])
	names = [product]
	words = [w for w in re.split(r'\s+', product) if w.lower() not in ('httpd', 'server', 'service', 'daemon', 'smtpd', 'ftpd', 'sshd', 'pop3d', 'imapd')]
	if words and ' '.join(words) != product:
		names.append(' '.join(words))
	if len(words) > 1:
		names.append(words[0] if words[0].lower() not in ('microsoft', 'apache', 'the') or len(words) == 1 else ' '.join(words[:2]))
	out = []
	for v in dict.fromkeys([full, short]):
		for n in dict.fromkeys(names):
			out.append(f'{n} {v}')
	return list(dict.fromkeys(out))

def rows(exe, query):
	try:
		res = subprocess.run([exe, '--disable-colour', query], capture_output=True, text=True, timeout=60)
	except subprocess.TimeoutExpired:
		return ['[!] searchsploit timed out']
	return [l for l in res.stdout.splitlines() if ' | ' in l and 'Exploit Title' not in l and 'Shellcode Title' not in l]

class SearchsploitVersions(Report):

	def __init__(self):
		super().__init__()
		self.name = 'Searchsploit Versions'
		self.tags = ['default', 'safe', 'report', 'local-addition']

	async def run(self, targets):
		exe = shutil.which('searchsploit')
		if exe is None:
			return
		for target in targets:
			# TCP XML from AutoRecon plus the launcher's separate UDP scan (scans/udp-top100.xml), if present.
			xmls = sorted(set(glob.glob(os.path.join(target.scandir, 'xml', '*.xml')) + glob.glob(os.path.join(target.scandir, 'udp-top100.xml'))))
			xmls = [x for x in xmls if os.path.getsize(x) > 0]
			if not xmls:
				continue
			found, skipped = services(xmls)
			out = os.path.join(target.scandir, '_searchsploit_versions.txt')
			total = 0
			with open(out, 'w') as fh:
				fh.write('# Offline Exploit-DB lookup of service VERSIONS found by AutoRecon (services without a version are not looked up).\n')
				fh.write('# Leads only: confirm exact version, prerequisites and target OS before using anything.\n')
				fh.write('# Read an entry: searchsploit -x EDB-ID   Copy it: searchsploit -m EDB-ID\n\n')
				for (product, version), ports in sorted(found.items()):
					fh.write('=' * 78 + f'\n# {product} {version}   ({", ".join(ports)})\n' + '=' * 78 + '\n')
					hit = False
					for q in queries(product, version):
						# Report plugins run concurrently; a blocking subprocess here stalled the
						# others and the heartbeat. Off the loop, still one lookup at a time.
						r = await asyncio.to_thread(rows, exe, q)
						if r:
							hit = True
							total += min(len(r), MAX_ROWS)
							fh.write(f'## searchsploit "{q}"  ({len(r)} row(s))\n' + '\n'.join(r[:MAX_ROWS]) + '\n')
							if len(r) > MAX_ROWS:
								fh.write(f'... {len(r) - MAX_ROWS} more: searchsploit "{q}"\n')
							break            # the most specific query that matched is enough
					if not hit:
						fh.write('no Exploit-DB title matches this product and version (tried: ' + '; '.join(queries(product, version)) + ')\n')
					fh.write('\n')
				if not found:
					fh.write('No service reported a version number, so nothing was looked up.\n\n')
				if skipped:
					fh.write('# Not looked up (no version detected): ' + ', '.join(skipped) + '\n')
				fh.write(f'# TOTAL-LEADS: {total}\n')
