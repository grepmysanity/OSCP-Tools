from autorecon.plugins import ServiceScan
from autorecon.config import config
import asyncio, concurrent.futures, os, socket, struct

# Local addition. TFTP has no listing command, so the only way to know what a server holds is
# to ask for likely names. Stock AutoRecon records a banner only (Nmap's tftp-enum is tagged intrusive and
# excluded). This plugin sends one read request (RRQ) per candidate name and keeps ONLY the first data
# block (at most 512 bytes) to learn that the file exists and roughly how big it is; the transfer is then
# cancelled with a TFTP error packet. Nothing is written to the server.
# Names: a short list of configuration files that matter on exam hosts, then Nmap's tftplist.txt (minus
# templated names). Stops early if the server answers nothing at all for the first 25 names.
# Output: udp_PORT_tftp_enum.txt (found files first) and tftp_found_files.txt (one name per line).

SHORTLIST = ['startup-config', 'running-config', 'config.txt', 'config.bin', 'config.cfg', 'router.cfg', 'switch.cfg', 'boot.ini', 'unattend.xml',
	'sysprep.inf', 'sysprep.xml', 'web.config', 'backup.cfg', 'backup.zip', 'backup.tar', 'passwords.txt', 'password.txt', 'users.txt', 'admin.cfg',
	'firmware.bin', 'image.bin', 'bootfile', 'pxelinux.cfg/default', 'pxelinux.0', 'grub.cfg', 'menu.lst', 'ntp.conf', 'snmpd.conf', 'sip.conf',
	'extensions.conf', 'phone.cfg', 'cisco.cfg', 'vlan.dat', 'network-confg', 'cisconet.cfg', 'ciscortr.cfg', 'cisco-confg', 'router-confg', 'SIPDefault.cnf',
	'XMLDefault.cnf.xml', 'dialplan.xml', 'test.txt', 'readme.txt', 'index.html', 'id_rsa', 'authorized_keys', 'shadow', 'passwd', 'flag.txt', 'proof.txt', 'local.txt']
TIMEOUT, WORKERS, EARLY_STOP = 1.0, 8, 25


def candidates():
	names = list(SHORTLIST)
	try:
		with open('/usr/share/nmap/nselib/data/tftplist.txt', errors='replace') as fh:
			for l in fh:
				n = l.strip()
				if n and '{' not in n and n not in names:
					names.append(n)
	except OSError:
		pass
	return names[:320]


def rrq(host, port, name):
	"""Returns ('found', first_block_len) | ('missing', error_text) | ('silent', None) | ('error', text)."""
	s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
	s.settimeout(TIMEOUT)
	try:
		s.sendto(b'\x00\x01' + name.encode('latin-1', 'replace') + b'\x00octet\x00', (host, port))
		data, addr = s.recvfrom(1024)
		if len(data) < 4:
			return 'error', 'short reply'
		op = struct.unpack('!H', data[:2])[0]
		if op == 3:                                   # DATA: the file exists
			try:
				s.sendto(b'\x00\x05\x00\x00listing only\x00', addr)   # ERROR: cancel the transfer
			except OSError:
				pass
			return 'found', len(data) - 4
		if op == 5:                                   # ERROR: usually "file not found"
			return 'missing', data[4:].split(b'\x00')[0].decode('latin-1', 'replace')
		if op == 6:                                   # OACK: options accepted, file exists
			try:
				s.sendto(b'\x00\x05\x00\x00listing only\x00', addr)
			except OSError:
				pass
			return 'found', -1
		return 'error', f'opcode {op}'
	except socket.timeout:
		return 'silent', None
	except OSError as e:
		return 'error', str(e)
	finally:
		s.close()


def probe_all(host, port):
	names = candidates()
	found, missing_msgs, silent, errors = [], {}, 0, 0
	with concurrent.futures.ThreadPoolExecutor(max_workers=WORKERS) as ex:
		head = list(ex.map(lambda n: (n, rrq(host, port, n)), names[:EARLY_STOP]))
		results = head
		if all(r[1][0] == 'silent' for r in head):
			return found, missing_msgs, len(head), errors, True, len(names)
		results += list(ex.map(lambda n: (n, rrq(host, port, n)), names[EARLY_STOP:]))
	for n, (st, info) in results:
		if st == 'found':
			found.append((n, info))
		elif st == 'missing':
			missing_msgs[info] = missing_msgs.get(info, 0) + 1
		elif st == 'silent':
			silent += 1
		else:
			errors += 1
	return found, missing_msgs, silent, errors, False, len(names)


class TFTPEnum(ServiceScan):

	def __init__(self):
		super().__init__()
		self.name = 'TFTP File Enumeration'
		self.slug = 'tftp-enum'
		self.tags = ['default', 'safe', 'tftp', 'local-addition']

	def configure(self):
		self.match_service_name('^tftp')

	def manual(self, service, plugin_was_run):
		service.add_manual_commands('TFTP: fetch one file that was found (read), or try more names:', [
			'tftp {address} {port} -c get FILENAME',
			'nmap -sU -p {port} --script tftp-enum --script-args tftp-enum.filelist=/usr/share/nmap/nselib/data/tftplist.txt {address}   # Nmap variant (tagged intrusive: more requests)',
		])

	async def run(self, service):
		if service.protocol != 'udp':
			return
		target = service.target
		scandir = target.scandir if config['no_port_dirs'] else os.path.join(target.scandir, service.protocol + str(service.port))
		os.makedirs(scandir, exist_ok=True)
		try:
			found, missing, silent, errors, dead, total = await asyncio.wait_for(asyncio.to_thread(probe_all, target.address, service.port), 600)
		except Exception as e:
			found, missing, silent, errors, dead, total = [], {}, 0, 0, False, 0
			service.error('TFTP enumeration failed: ' + str(e).replace('{', '{{').replace('}', '}}'))
		L = [f'# TFTP file enumeration of {target.address}:{service.port}/udp (read requests only; first data block kept, transfer cancelled)', '',
		     f'# Names tried: {EARLY_STOP if dead else total}; found: {len(found)}; "not found" style errors: {sum(missing.values())}; no reply: {silent}; other: {errors}', '']
		if dead:
			L += ['The server did not answer any of the first 25 read requests. Either it only serves a fixed directory with other names, it filters by client, or the port is open|filtered noise.', '',
			      'Try by hand with a name you have seen elsewhere (a config file name from a web page or SNMP): tftp ' + target.address + ' -c get NAME']
		if found:
			L += ['## Files that exist', ''] + [f'- `{n}`' + (f' (first block {b} bytes{"; file is smaller than 512 bytes" if 0 <= b < 512 else ""})' if b >= 0 else '') for n, b in found]
			with open(os.path.join(scandir, 'tftp_found_files.txt'), 'w') as fh:
				fh.write('\n'.join(n for n, _ in found) + '\n')
		if missing:
			L += ['', '## Server error texts (how it says "no")', ''] + [f'- `{k}` × {v}' for k, v in sorted(missing.items(), key=lambda x: -x[1])]
		with open(os.path.join(scandir, f'{service.protocol}_{service.port}_tftp_enum.txt'), 'w') as fh:
			fh.write('\n'.join(L) + '\n')
		if found:
			service.info('{byellow}TFTP: ' + str(len(found)) + ' file(s) exist{rst} (' + ', '.join(n for n, _ in found[:5]) + ('…' if len(found) > 5 else '') + ') -> tftp_found_files.txt')
