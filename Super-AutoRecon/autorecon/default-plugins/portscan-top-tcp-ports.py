from autorecon.plugins import PortScan
from autorecon.config import config
import asyncio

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

class QuickTCPPortScan(PortScan):

	def __init__(self):
		super().__init__()
		self.name = 'Top TCP Ports'
		self.description = 'Performs an Nmap scan of the top 1000 TCP ports.'
		self.type = 'tcp'
		self.tags = ['default', 'default-port-scan']
		self.priority = 0

	async def run(self, target):
		if target.ports: # Don't run this plugin if there are custom ports.
			return []

		if config['proxychains']:
			traceroute_os = ''
		else:
			traceroute_os = ' -A --osscan-guess'

		process, stdout, stderr = await target.execute('nmap {nmap_extra} -sV -sC --version-all' + traceroute_os + ' -oN "{scandir}/_quick_tcp_nmap.txt" -oX "{scandir}/xml/_quick_tcp_nmap.xml" {address}', blocking=False)
		services = await target.extract_services(stdout)

		for service in services:
			# Check if HTTP service appears to be WinRM. If so, override service name as wsman.
			await detect_wsman(service, target)

		await process.wait()
		return services
