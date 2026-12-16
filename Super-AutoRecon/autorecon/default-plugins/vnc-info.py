from autorecon.plugins import ServiceScan

# Local addition. The stock nmap-vnc plugin is excluded for exam safety because its
# wildcard pulls in scripts that run with unsafe=1. This runs ONLY vnc-info (category: default, safe):
# protocol version and the security types offered. "None" among the security types means the server
# accepts connections without a password. Nothing is authenticated or brute-forced.

class VNCInfo(ServiceScan):

	def __init__(self):
		super().__init__()
		self.name = 'VNC Info (safe)'
		self.slug = 'vnc-info-safe'
		self.tags = ['default', 'safe', 'vnc', 'local-addition']

	def configure(self):
		self.match_service_name(['^vnc', '^rfb'])
		self.add_pattern(r'(?i)Security types:\s*\n?\s*None', description='VNC accepts connections WITHOUT authentication (security type None)')

	def manual(self, service, plugin_was_run):
		service.add_manual_commands('VNC: connect by hand once a password is known (or none is required):', [
			'vncviewer {address}:{port}',
			'xtightvncviewer -passwd PASSFILE {address}:{port}   # vncpasswd to create PASSFILE; vncpwd decodes a stored one',
		])

	async def run(self, service):
		await service.execute('nmap {nmap_extra} -sV -p {port} --script="banner,vnc-info" -oN "{scandir}/{protocol}_{port}_vnc_info_nmap.txt" -oX "{scandir}/xml/{protocol}_{port}_vnc_info_nmap.xml" {address}')
