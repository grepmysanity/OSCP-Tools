from autorecon.plugins import ServiceScan

# Local addition. The stock nmap-rmi plugin is excluded for exam safety because it also runs
# the rmi-vuln-classloader probe. This runs ONLY rmi-dumpregistry (category: default, safe): the objects
# bound in the RMI registry, their classes and the endpoints they point at. No probe, no payload.

class RMIRegistry(ServiceScan):

	def __init__(self):
		super().__init__()
		self.name = 'RMI Registry (safe)'
		self.slug = 'rmi-registry-safe'
		self.tags = ['default', 'safe', 'rmi', 'local-addition']

	def configure(self):
		self.match_service_name(['^java-rmi', '^rmiregistry', '^rmi'])
		self.add_pattern(r'(?i)(jmxrmi|RMIServer|javax\.management)', description='JMX over RMI exposed: check whether it requires authentication')

	def manual(self, service, plugin_was_run):
		service.add_manual_commands('RMI: enumerate the registry and bound objects in detail (read-only):', [
			'nmap -Pn -sV -p {port} --script rmi-dumpregistry {address}',
			'# remote-method-guesser / beanshooter are the usual next step; check their options before running anything that writes',
		])

	async def run(self, service):
		await service.execute('nmap {nmap_extra} -sV -p {port} --script="banner,rmi-dumpregistry" -oN "{scandir}/{protocol}_{port}_rmi_registry_nmap.txt" -oX "{scandir}/xml/{protocol}_{port}_rmi_registry_nmap.xml" {address}')
