from autorecon.plugins import ServiceScan

class SNMPWalk(ServiceScan):

	def __init__(self):
		super().__init__()
		self.name = "SNMPWalk"
		self.tags = ['default', 'safe', 'snmp']

	def configure(self):
		self.match_service_name('^snmp')
		self.match_port('udp', 161)
		self.run_once(True)

	async def run(self, service):
		await service.execute('snmpwalk -c public -v 1 {address} 2>&1', outfile='{protocol}_{port}_snmp_snmpwalk.txt')
		await service.execute('snmpwalk -c public -v 1 {address} 1.3.6.1.2.1.25.1.6.0 2>&1', outfile='{protocol}_{port}_snmp_snmpwalk_system_processes.txt')
		await service.execute('snmpwalk -c public -v 1 {address} 1.3.6.1.2.1.25.4.2.1.2 2>&1', outfile='{scandir}/{protocol}_{port}_snmp_snmpwalk_running_processes.txt')
		await service.execute('snmpwalk -c public -v 1 {address} 1.3.6.1.2.1.25.4.2.1.4 2>&1', outfile='{protocol}_{port}_snmp_snmpwalk_process_paths.txt')
		await service.execute('snmpwalk -c public -v 1 {address} 1.3.6.1.2.1.25.2.3.1.4 2>&1', outfile='{protocol}_{port}_snmp_snmpwalk_storage_units.txt')
		await service.execute('snmpwalk -c public -v 1 {address} 1.3.6.1.2.1.25.2.3.1.4 2>&1', outfile='{protocol}_{port}_snmp_snmpwalk_software_names.txt')
		await service.execute('snmpwalk -c public -v 1 {address} 1.3.6.1.4.1.77.1.2.25 2>&1', outfile='{protocol}_{port}_snmp_snmpwalk_user_accounts.txt')
		await service.execute('snmpwalk -c public -v 1 {address} 1.3.6.1.2.1.6.13.1.3 2>&1', outfile='{protocol}_{port}_snmp_snmpwalk_tcp_ports.txt')
		# --- high-value additions (OIDs the stock plugin does not already walk) ---
		# Full tree from the root — the stock plugin's first walk only covers mib-2 (1.3.6.1.2.1),
		# so it never reaches the enterprise branches below. This is the single biggest fix.
		await service.execute('snmpwalk -c public -v 1 {address} .1 2>&1', outfile='{protocol}_{port}_snmp_snmpwalk_full.txt')
		await service.execute('snmpwalk -c public -v 1 {address} 1.3.6.1.2.1.1 2>&1', outfile='{protocol}_{port}_snmp_snmpwalk_system.txt')
		await service.execute('snmpwalk -c public -v 1 {address} 1.3.6.1.2.1.2.2.1 2>&1', outfile='{protocol}_{port}_snmp_snmpwalk_interfaces.txt')
		await service.execute('snmpwalk -c public -v 1 {address} 1.3.6.1.2.1.4.20.1 2>&1', outfile='{protocol}_{port}_snmp_snmpwalk_ip_addresses.txt')
		await service.execute('snmpwalk -c public -v 1 {address} 1.3.6.1.2.1.4.21.1 2>&1', outfile='{protocol}_{port}_snmp_snmpwalk_routing.txt')
		await service.execute('snmpwalk -c public -v 1 {address} 1.3.6.1.2.1.4.22.1 2>&1', outfile='{protocol}_{port}_snmp_snmpwalk_arp.txt')
		await service.execute('snmpwalk -c public -v 1 {address} 1.3.6.1.2.1.7.5.1.2 2>&1', outfile='{protocol}_{port}_snmp_snmpwalk_udp_ports.txt')
		# Process command-line parameters — stock has names + paths but NOT params (where cmdline secrets land)
		await service.execute('snmpwalk -c public -v 1 {address} 1.3.6.1.2.1.25.4.2.1.5 2>&1', outfile='{protocol}_{port}_snmp_snmpwalk_process_params.txt')
		# Installed software — the stock 'software_names' line walks the storage OID by mistake; this is the real one
		await service.execute('snmpwalk -c public -v 1 {address} 1.3.6.1.2.1.25.6.3.1.2 2>&1', outfile='{protocol}_{port}_snmp_snmpwalk_installed_software.txt')
		await service.execute('snmpwalk -c public -v 1 {address} 1.3.6.1.4.1.77.1.4.1 2>&1', outfile='{protocol}_{port}_snmp_snmpwalk_domain.txt')
		await service.execute('snmpwalk -c public -v 1 {address} 1.3.6.1.4.1.77.1.2.27 2>&1', outfile='{protocol}_{port}_snmp_snmpwalk_shares.txt')
		# NET-SNMP-EXTEND-MIB — extend commands/args + their output (a common credential-leak branch)
		await service.execute('snmpwalk -c public -v 1 {address} 1.3.6.1.4.1.8072.1.3.2 2>&1', outfile='{protocol}_{port}_snmp_snmpwalk_extend_objects.txt')
		await service.execute('snmpwalk -c public -v 1 {address} 1.3.6.1.4.1.8072.1.3.2.3.1.2 2>&1', outfile='{protocol}_{port}_snmp_snmpwalk_extend_output.txt')
		# UCD-SNMP-MIB — legacy exec/extend + monitored processes (older-net-snmp leak class)
		await service.execute('snmpwalk -c public -v 1 {address} 1.3.6.1.4.1.2021.8 2>&1', outfile='{protocol}_{port}_snmp_snmpwalk_ucd_exec.txt')
		await service.execute('snmpwalk -c public -v 1 {address} 1.3.6.1.4.1.2021.2 2>&1', outfile='{protocol}_{port}_snmp_snmpwalk_ucd_processes.txt')
