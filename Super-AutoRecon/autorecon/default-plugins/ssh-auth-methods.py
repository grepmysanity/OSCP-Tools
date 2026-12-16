from autorecon.plugins import ServiceScan

# Local addition 2026-12-09. Which SSH authentication methods are offered (publickey only? password?
# keyboard-interactive?) decides whether a found password is even usable on SSH. nmap ssh-auth-methods
# starts ONE unauthenticated "none" auth request per user name given; it never tries a password.
# NSE categories are auth,intrusive only because it opens an auth exchange, so it is run by name here.

class SSHAuthMethods(ServiceScan):

	def __init__(self):
		super().__init__()
		self.name = 'SSH Auth Methods'
		self.slug = 'ssh-auth-methods'
		self.tags = ['default', 'safe', 'ssh', 'local-addition']

	def configure(self):
		self.match_service_name('^ssh')

	async def run(self, service):
		# -sV is required, not decoration: the NSE portrule is port_or_service(22, "ssh"), so without
		# service detection the script silently does not run on an SSH service that is not on port 22.
		# Every stock nmap-* plugin passes -sV for the same reason.
		await service.execute('nmap {nmap_extra} -sV -p {port} --script=ssh-auth-methods --script-args="ssh.user=root" -oN "{scandir}/{protocol}_{port}_ssh_auth_methods.txt" {address}',
			outfile=None)
		service.add_manual_command('SSH: auth methods for a specific user you found:',
			'nmap -Pn -p {port} --script=ssh-auth-methods --script-args="ssh.user=USERNAME" {address}')
