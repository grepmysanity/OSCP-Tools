from autorecon.plugins import ServiceScan
from autorecon.config import config
import os, re, shutil

# Local addition 2026-12-09. ident (tcp/113, RFC 1413) can say which local account owns each listening
# service (e.g. "22 -> root", "8080 -> tomcat"): free usernames for the user list. For every TCP port
# AutoRecon has found on the target, ident-query opens a plain connection and asks the ident service who
# owns it. Read-only enumeration (equivalent to ident-user-enum); nothing is sent to the services.

# Found on PATH first, then beside this plugin, so the plugin works on a machine that lays its tools
# out differently. AUTORECON_IDENT_QUERY overrides both.
def _helper():
	for cand in (os.environ.get('AUTORECON_IDENT_QUERY'),
	             shutil.which('ident-query'),
	             os.path.join(os.path.dirname(os.path.abspath(__file__)), 'ident-query')):
		if cand and os.access(cand, os.X_OK):
			return cand
	return os.environ.get('AUTORECON_IDENT_QUERY') or 'ident-query'

HELPER = _helper()


class IdentEnum(ServiceScan):

	def __init__(self):
		super().__init__()
		self.name = 'Ident User Enumeration'
		self.slug = 'ident-enum'
		self.tags = ['default', 'safe', 'ident', 'local-addition']

	def configure(self):
		# match_port is a RESTRICTION on the service-name match, not a second trigger: with
		# match_service_name(['^ident','^auth$']) the plugin only ran when nmap managed to name the
		# service, and nmap routinely cannot fingerprint a terse ident daemon (a test one came back as
		# "reverse-ssl"). Match any name and let the port be the gate, which is what tcp/113 means.
		self.match_service_name('.*')
		self.match_port('tcp', 113)
		# See ike-scan: a port restriction only applies within its own protocol, so without this
		# ports['udp'] stays empty and '.*' matches every UDP service (53, 161, ...).
		self.match_port('udp', 0)

	def check(self):
		if not os.access(HELPER, os.X_OK):
			self.error('ident-query helper missing: ' + HELPER)
			return False

	async def run(self, service):
		if service.protocol != 'tcp':
			return
		# target.services holds full_tag STRINGS ("tcp/113/reverse-ssl/insecure"), not Service objects,
		# so they are parsed rather than attribute-accessed. It is filled as services are scanned, so
		# this asks about the ports known so far; the manual command below re-runs it against the lot.
		ports = {service.port}
		for tag in service.target.services:
			parts = str(tag).split('/')
			if len(parts) >= 2 and parts[0] == 'tcp' and parts[1].isdigit():
				ports.add(int(parts[1]))
		ports = sorted(ports)
		_, out, _ = await service.execute(HELPER + ' {address} ' + ' '.join(str(p) for p in ports) + ' --ident-port {port} 2>&1',
			outfile='{protocol}_{port}_ident_owners.txt')
		owners = [m.groups() for m in (re.match(r'^(\d+)\s+USERID\s+\S+\s+(\S+)', l) for l in await out.readlines()) if m]
		if owners:
			scandir = service.target.scandir if config['no_port_dirs'] else os.path.join(service.target.scandir, service.protocol + str(service.port))
			os.makedirs(scandir, exist_ok=True)
			with open(os.path.join(scandir, 'ident_users.txt'), 'w') as fh:
				fh.write('\n'.join(dict.fromkeys(u for _, u in owners)) + '\n')
			service.info('{byellow}ident: ' + ', '.join(f'{p}->{u}' for p, u in owners[:8]) + '{rst} -> ident_users.txt')
		service.add_manual_command('ident: re-run after the full TCP scan finishes so every port is asked:',
			HELPER + ' {address} --ident-port {port} PORT [PORT ...]')
