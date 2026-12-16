from autorecon.plugins import ServiceScan
from autorecon.config import config
import asyncio, os, re, socket, ssl

# Local addition. Probe service names outside this plugin's known-name list.
# Whois names also match nmap-safe-extra, so this generic probe handles other names.
# For matching TCP services this records bounded response data; another plugin may also run.
#   * the banner the service sends on connect
#   * its answer to an empty line, to HELP, to a plain word and to an HTTP request
# Each probe uses a fresh connection, 4 s timeout, 2000 bytes at most. Nothing else is sent.
# Output: tcp_PORT_unmatched_probe.txt    Re-run alone: --tags unmatched

KNOWN = re.compile(r'^(http|https|ssl/http|nacn_http|ncacn_http|smb|microsoft-ds|netbios|msrpc|ldap|kerberos|kpasswd|domain|dns|mdns|'
                   r'ssh|ftp|smtp|pop3|imap|nntp|mysql|ms-sql|mssql|oracle|redis|mongod|cassandra|ms-wbt|rdp|vnc|snmp|nfs|rpcbind|mountd|'
                   r'telnet|tftp|ntp|sip|rsync|ipp|cups|ajp|finger|irc|distcc|java-rmi|rmiregistry|wsman|winrm|tcpwrapped|mc-nmf|'
                   r'globalcatldap|ldaps|ldapssl|msft-gc|upnp|ssdp|zeroconf|'
                   r'postgres|pgsql|x11|mqtt|amqp|memcache|rtsp|afp|iscsi|db2|drda|hadoop|hdfs|hbase|asf-rmcp|ipmi|jdwp|rusers|tn3270|xmpp|jabber|t3|weblogic|epmd|dict|gopher|flume|ganglia|rpcap|sstp|wsdd|ws-discovery|citrix|ica|docker|couchdb|teamspeak|ventrilo|bitcoin|riak|voldemort|vmware|isakmp|ike|zookeeper|kafka|nats|whois|ident|exec|login|shell|rexec|rlogin|rsh|activemq|openwire|openvpn|socks)', re.I)

PROBES = [('banner (nothing sent)', b''), ('empty line', b'\r\n'), ('HELP', b'HELP\r\n'), ('plain word "test"', b'test\r\n'),
          ('HTTP request', b'GET / HTTP/1.0\r\n\r\n')]

def probe(host, port, secure, payload):
	try:
		s = socket.create_connection((host, port), timeout=4)
		if secure:
			s = ssl._create_unverified_context().wrap_socket(s, server_hostname=host)
		s.settimeout(4)
		if payload:
			s.sendall(payload)
		data = b''
		try:
			while len(data) < 2000:
				chunk = s.recv(2000 - len(data))
				if not chunk:
					break
				data += chunk
		except (socket.timeout, ssl.SSLError):
			pass
		s.close()
		return data
	except Exception as e:
		return f'[{type(e).__name__}: {e}]'.encode()

def show(data):
	if not data:
		return '(no data within 4 s)'
	text = data.decode('utf-8', errors='replace')
	printable = sum(1 for c in text if c.isprintable() or c in '\r\n\t')
	if printable < len(text) * 0.85:
		return 'binary, hex: ' + data[:120].hex(' ')
	return text.rstrip()

def run_probes(host, port, secure):
	lines, answered = [], 0
	for label, payload in PROBES:
		data = probe(host, port, secure, payload)
		if data and not data.startswith(b'['):
			answered += 1
		lines += [f'### {label}', show(data), '']
	return lines, answered

class UnmatchedService(ServiceScan):

	def __init__(self):
		super().__init__()
		self.name = 'Unmatched Service Probe'
		self.slug = 'unmatched-service'
		self.tags = ['default', 'safe', 'unmatched', 'local-addition']

	def configure(self):
		self.match_all_service_names(True)

	def manual(self, service, plugin_was_run):
		if service.protocol == 'tcp' and not KNOWN.match(service.name.rstrip('?')):
			service.add_manual_commands('Unrecognised service: talk to it by hand and search for the banner text:', [
				'nc -nv {address} {port}',
				'nmap -Pn -sV --version-all -p {port} {address}',
			])

	async def run(self, service):
		name = service.name.rstrip('?')
		if service.protocol != 'tcp' or KNOWN.match(name):
			return
		target = service.target
		scandir = target.scandir if config['no_port_dirs'] else os.path.join(target.scandir, service.protocol + str(service.port))
		os.makedirs(scandir, exist_ok=True)
		out = os.path.join(scandir, f'{service.protocol}_{service.port}_unmatched_probe.txt')
		try:
			lines, answered = await asyncio.wait_for(asyncio.to_thread(run_probes, target.address, service.port, bool(service.secure)), 60)
		except Exception as e:
			lines, answered = [f'# Error: {type(e).__name__}: {e}'], 0
		head = [f'# Generic probe for "{service.name}" on {service.protocol}/{service.port} of {target.address}',
		        '# Review other plugin logs before concluding this is the only coverage.',
		        f'# Probes answered: {answered} of {len(PROBES)}.  By hand: nc -nv {target.address} {service.port}', '']
		with open(out, 'w') as fh:
			fh.write('\n'.join(head + lines) + '\n')
		service.info('{byellow}Unmatched service{rst} "' + service.name.replace('{', '{{').replace('}', '}}') + '" on port ' + str(service.port) + ': ' + str(answered) + ' generic probe(s) answered — review other plugin logs and enumerate by hand.')
