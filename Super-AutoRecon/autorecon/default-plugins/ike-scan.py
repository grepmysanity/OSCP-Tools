from autorecon.plugins import ServiceScan
from shutil import which
import os

# Local addition 2026-12-09. IKE/IPsec VPN (udp/500). nmap-safe-extra only records ike-version.
# ike-scan main mode (-M) fingerprints the VPN: accepted transforms (encryption/hash/auth/DH group),
# vendor IDs and whether PSK auth is used. Main mode exchanges no identity or key material.
# Aggressive mode (which can return a crackable PSK hash for a valid group ID) stays a MANUAL step.
# Source port 500 needs root; as a normal user a random source port is used (some VPNs ignore that).

class IKEScan(ServiceScan):

	def __init__(self):
		super().__init__()
		self.name = 'IKE Scan'
		self.slug = 'ike-scan'
		self.tags = ['default', 'safe', 'ike', 'vpn', 'local-addition']

	def configure(self):
		# As with ident-enum: match_port restricts the name match rather than adding a trigger, and an
		# IKE responder that does not answer nmap's probe is left unnamed. udp/500 is the gate.
		self.match_service_name('.*')
		self.match_port('udp', 500)
		# '.*' matches any name, but main.py only applies a port restriction WITHIN a protocol:
		# `if plugin.ports[proto] and port not in plugin.ports[proto]`. With ports['tcp'] empty that
		# test is skipped for TCP services and '.*' then matches every one of them. Requiring an
		# impossible TCP port keeps the list truthy so every real TCP service fails the check.
		self.match_port('tcp', 0)

	def check(self):
		if which('ike-scan') is None:
			self.error('ike-scan not found (apt install ike-scan)')
			return False

	async def run(self, service):
		if service.protocol != 'udp':
			return
		sport = '' if os.geteuid() == 0 else ' --sport=0'
		await service.execute('ike-scan -M' + sport + ' {address} 2>&1', outfile='{protocol}_{port}_ike_scan_main.txt')
		await service.execute('ike-scan -M --showbackoff' + sport + ' {address} 2>&1', outfile='{protocol}_{port}_ike_scan_backoff.txt')
		service.add_manual_commands('IKE: aggressive mode (returns a PSK hash only for a valid group/ID; crack offline with psk-crack/hashcat 5400):', [
			'sudo ike-scan -M -A --id=GROUPNAME -Ppsk_{address}.txt {address}',
			'psk-crack -d /usr/share/wordlists/rockyou.txt psk_{address}.txt',
		])
