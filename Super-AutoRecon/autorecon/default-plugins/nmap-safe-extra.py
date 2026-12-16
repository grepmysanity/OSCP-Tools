from autorecon.plugins import ServiceScan

# Local addition. The long tail of services that stock AutoRecon has no plugin for, each
# handled with the SAFE Nmap scripts that exist for it (no brute, intrusive, dos, exploit or external
# category). One nmap run per matching service. Where no script exists, the banner is recorded and the
# right manual command is suggested. Services already covered by another plugin are not repeated here.

# (service-name regexes, NSE scripts, note for the manual-commands file)
TABLE = [
	(['^postgres', '^pgsql'], 'banner,ssl-cert', 'PostgreSQL: version is in the banner; everything else needs credentials: psql -h {address} -p {port} -U postgres'),
	(['^x11'], 'x11-access', 'X11: if access is granted, screenshots/keylogging of the display are possible: xwd -root -display {address}:0 -out x.xwd'),
	(['^mqtt'], 'mqtt-subscribe', 'MQTT: anonymous subscribe listed topics above; mosquitto_sub -h {address} -p {port} -t "#" -v'),
	(['^amqp'], 'amqp-info', 'AMQP/RabbitMQ: management UI is usually on 15672 (http)'),
	(['^memcache'], 'memcached-info', 'memcached: echo "stats slabs" | nc {address} {port}  then  stats cachedump SLAB 100  to list keys'),
	(['^rtsp'], 'rtsp-methods', 'RTSP: ffplay/vlc rtsp://{address}:{port}/ with common stream paths'),
	(['^afp'], 'afp-serverinfo,afp-showmount', 'AFP: shares listed above; mount with afp_client or Finder if guest is allowed'),
	(['^iscsi'], 'iscsi-info', 'iSCSI: targets listed above; iscsiadm -m discovery -t st -p {address}'),
	(['^db2', '^drda', '^ibm-db2'], 'db2-das-info,drda-info', 'DB2: version/instance above; db2 client needed for more'),
	(['^hadoop', '^hdfs'], 'hadoop-datanode-info,hadoop-jobtracker-info,hadoop-namenode-info,hadoop-tasktracker-info,hadoop-secondary-namenode-info', 'Hadoop: web UIs (50070, 8088, 9870) usually unauthenticated; HDFS browse via WebHDFS'),
	(['^hbase'], 'hbase-master-info,hbase-region-info', 'HBase: master/region info above'),
	(['^asf-rmcp', '^ipmi'], 'ipmi-version', 'IPMI: version 2.0 with RAKP enabled may leak a crackable hash per user; check vendor and cipher-0 support by hand'),
	(['^jdwp'], 'jdwp-info', 'JDWP: a Java debug port with no authentication allows code execution; confirm the version above and document before using any PoC'),
	(['^rusersd', '^rusers'], 'rusers', 'rusers: logged-on users listed above'),
	(['^tn3270'], 'tn3270-screen', 'TN3270 mainframe screen captured above'),
	(['^xmpp', '^jabber'], 'xmpp-info', 'XMPP: features and auth mechanisms above'),
	(['^t3', '^weblogic'], 'weblogic-t3-info', 'WebLogic T3: version above; check it against known deserialization issues before anything else'),
	(['^epmd'], 'epmd-info', 'Erlang port mapper: node names and ports above; an Erlang cookie would give a shell'),
	(['^dict'], 'dict-info', 'DICT server info above'),
	(['^gopher'], 'gopher-ls', 'Gopher listing above'),
	(['^flume'], 'flume-master-info', 'Flume master info above'),
	(['^ganglia'], 'ganglia-info', 'Ganglia cluster info above'),
	(['^rpcap'], 'rpcap-info', 'rpcap: remote capture daemon; authentication mode above'),
	(['^sstp'], 'sstp-discover', 'SSTP VPN endpoint'),
	(['^wsdd', '^ws-discovery'], 'wsdd-discover', 'WS-Discovery: device info above'),
	(['^citrix', '^ica'], 'citrix-enum-apps', 'Citrix published applications above'),
	(['^docker'], 'docker-version', 'Docker API: see the exposed-api plugin output on the same port'),
	(['^couchdb'], 'couchdb-databases,couchdb-stats', 'CouchDB: see the exposed-api plugin output on the same port'),
	(['^teamspeak'], 'teamspeak2-version', 'TeamSpeak version above'),
	(['^ventrilo'], 'ventrilo-info', 'Ventrilo info above'),
	(['^bitcoin'], 'bitcoin-info,bitcoinrpc-info', 'Bitcoin node/RPC info above'),
	(['^riak'], 'riak-http-info', 'Riak info above'),
	(['^voldemort'], 'voldemort-info', 'Voldemort info above'),
	(['^vmware', '^vmware-auth'], 'vmware-version', 'VMware service version above'),
	(['^isakmp', '^ike'], 'ike-version', 'IKE/IPsec VPN: vendor and version above; ike-scan {address} for aggressive-mode checks'),
	(['^upnp', '^ssdp'], 'upnp-info', 'UPnP device description above; check the description URL for the admin interface'),
	(['^zookeeper'], 'banner', 'ZooKeeper four-letter words (read-only): echo stat | nc {address} {port}; echo envi | nc {address} {port}; echo dump | nc {address} {port}'),
	(['^kafka'], 'banner', 'Kafka: kafka-topics.sh --bootstrap-server {address}:{port} --list  (client needed)'),
	(['^nats'], 'banner', 'NATS: banner shows version and auth_required'),
	(['^whois'], 'banner', 'whois: query the service by hand: whois -h {address} -p {port} test  — custom registries often leak user/host lists'),
	(['^ident', '^auth$'], 'banner', 'ident: maps a TCP connection to a user: ident-user-enum {address} PORT [PORT ...]'),
	(['^exec$', '^login$', '^shell$', '^rexec', '^rlogin', '^rsh'], 'banner', 'r-services: inspect the banner and trust configuration; remote command execution is a separate, deliberate step'),
	(['^activemq', '^openwire', '^java-message-service'], 'banner', 'ActiveMQ: web console on 8161 (admin:admin is a common default to CHECK, one attempt, documented)'),
	(['^openvpn'], 'banner', 'OpenVPN endpoint (UDP); nothing to enumerate without a profile'),
	(['^socks'], 'banner,socks-auth-info', 'SOCKS proxy: auth methods above; an open proxy pivots into the internal network'),
	(['^nntp'], 'banner,nntp-ntlm-info', 'NNTP: covered by the stock plugin; listed for completeness'),
]
FILTER = ' and not (brute or intrusive or dos or exploit or external or fuzzer)'


class NmapSafeExtra(ServiceScan):

	def __init__(self):
		super().__init__()
		self.name = 'Nmap Safe Scripts (long-tail services)'
		self.slug = 'nmap-safe-extra'
		self.tags = ['default', 'safe', 'long-tail', 'local-addition']

	def configure(self):
		for names, _, _ in TABLE:
			self.match_service_name(names)
		self.add_pattern(r'(?i)X server access is granted', description='X11: display access is GRANTED without authentication')
		self.add_pattern(r'(?i)jdwp-info:\s*\n?\s*\|?\s*(VERSION|Runtime)', description='JDWP debug port answers: code execution is usually possible without authentication')
		self.add_pattern(r'(?i)docker-version:', description='Docker API answers without authentication')
		self.add_pattern(r'(?i)Authentication Mode:\s*(0|none|no authentication)', description='Service announces no authentication')
		self.add_pattern(r'(?i)(anonymous|guest) (access|login|bind) (is )?(allowed|accepted|granted|ok)', description='Anonymous access allowed')

	def _entry(self, service):
		import re
		for names, scripts, note in TABLE:
			if any(re.search(n, service.name) for n in names):
				return scripts, note
		return None, None

	def manual(self, service, plugin_was_run):
		_, note = self._entry(service)
		if note:
			service.add_manual_command('Long-tail service follow-up (read-only unless stated):', note)

	async def run(self, service):
		scripts, _ = self._entry(service)
		# Nmap's --script takes either a comma-separated list or a boolean
		# expression, never both: "(a,b) and not (c)" is rejected outright and
		# the whole run dies. Join the names with "or" so the parenthesised
		# group is a valid expression once FILTER is appended.
		if scripts:
			scripts = ' or '.join(n.strip() for n in scripts.split(',') if n.strip())
		if not scripts:
			return
		await service.execute('nmap {nmap_extra} -sV -p {port} ' + ('-sU ' if service.protocol == 'udp' else '') + '--script="(' + scripts + ')' + FILTER + '" -oN "{scandir}/{protocol}_{port}_' + service.name.replace('/', '_') + '_nmap.txt" -oX "{scandir}/xml/{protocol}_{port}_' + service.name.replace('/', '_') + '_nmap.xml" {address}')
