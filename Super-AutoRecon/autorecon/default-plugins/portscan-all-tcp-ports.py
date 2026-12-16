from autorecon.plugins import PortScan
from autorecon.config import config
import asyncio, re

async def detect_wsman(service, target):
	if service.name != 'http' or service.port not in (5985, 5986):
		return
	url = ('https' if service.secure else 'http') + '://' + target.address + ':' + str(service.port) + '/wsman'
	process = None
	try:
		process = await asyncio.create_subprocess_exec(
			'curl', '--silent', '--output', '/dev/null', '--write-out', '%{http_code}',
			'--connect-timeout', '3', '--max-time', '10', '--insecure', url,
			stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
		status, _ = await asyncio.wait_for(process.communicate(), timeout=12)
	except (OSError, asyncio.TimeoutError):
		if process is not None and process.returncode is None:
			process.kill()
			await process.wait()
		return
	if process.returncode == 0 and status.strip() in (b'401', b'405'):
		service.name = 'wsman'

class AllTCPPortScan(PortScan):

	def __init__(self):
		super().__init__()
		self.name = 'All TCP Ports'
		self.description = 'Performs an Nmap scan of all TCP ports.'
		self.type = 'tcp'
		self.specific_ports = True
		self.tags = ['default', 'default-port-scan', 'long']

	async def run(self, target):
		if config['proxychains']:
			traceroute_os = ''
		else:
			traceroute_os = ' -A --osscan-guess'

		if target.ports:
			if target.ports['tcp']:
				process, stdout, stderr = await target.execute('nmap {nmap_extra} -sV -sC --version-all' + traceroute_os + ' -p ' + target.ports['tcp'] + ' -oN "{scandir}/_full_tcp_nmap.txt" -oX "{scandir}/xml/_full_tcp_nmap.xml" {address}', blocking=False)
			else:
				return []
		else:
			process, stdout, stderr = await target.execute('nmap {nmap_extra} -sV -sC --version-all' + traceroute_os + ' -p- -oN "{scandir}/_full_tcp_nmap.txt" -oX "{scandir}/xml/_full_tcp_nmap.xml" {address}', blocking=False)
		services = []
		while True:
			line = await stdout.readline()
			if line is not None:
				match = re.search('^Discovered open port ([0-9]+)/tcp', line)
				if match:
					target.info('Discovered open port {bmagenta}tcp/' + match.group(1) + '{rst} on {byellow}' + target.address + '{rst}', verbosity=1)
				service = target.extract_service(line)

				if service:
					# Check if HTTP service appears to be WinRM. If so, override service name as wsman.
					await detect_wsman(service, target)

					services.append(service)
			else:
				break
		await process.wait()
		return services
