from autorecon.plugins import ServiceScan
from autorecon.config import config
from shutil import which
import os, re

# Local addition 2026-12-09. The stock nmap-finger plugin lists logged-on users only. finger-user-enum
# asks the finger service about each name in a short username list and reports the ones that exist
# (same idea as smtp-user-enum). Enumeration only; no logins. Wordlist: --global.username-wordlist.

class FingerUserEnum(ServiceScan):

	def __init__(self):
		super().__init__()
		self.name = 'Finger User Enumeration'
		self.slug = 'finger-user-enum'
		self.tags = ['default', 'safe', 'finger', 'local-addition']

	def configure(self):
		self.match_service_name('^finger')

	def check(self):
		if which('finger-user-enum.pl') is None and which('finger-user-enum') is None:
			self.error('finger-user-enum not found (apt install finger-user-enum)')
			return False

	async def run(self, service):
		tool = 'finger-user-enum.pl' if which('finger-user-enum.pl') else 'finger-user-enum'
		wl = self.get_global('username_wordlist', default='/usr/share/seclists/Usernames/top-usernames-shortlist.txt')
		_, out, _ = await service.execute(tool + ' -p {port} -U "' + wl + '" -t {address} -m 5 -s 5 2>&1',
			outfile='{protocol}_{port}_finger_user_enum.txt')
		users = []
		for l in await out.readlines():
			m = re.match(r'^([A-Za-z0-9._$-]{1,64})@\S+:\s*(.*)$', l.strip())
			# a real hit names a login/directory/shell; misses say "???", "no such user" or print nothing useful
			if m and re.search(r'(?i)login|directory|shell|tty|idle|on since|never logged', m.group(2)) and not re.search(r'(?i)\?\?\?|no such user|not found', m.group(2)):
				users.append(m.group(1))
		if users:
			scandir = service.target.scandir if config['no_port_dirs'] else os.path.join(service.target.scandir, service.protocol + str(service.port))
			os.makedirs(scandir, exist_ok=True)
			with open(os.path.join(scandir, 'finger_users.txt'), 'w') as fh:
				fh.write('\n'.join(dict.fromkeys(users)) + '\n')
			service.info('{byellow}finger: ' + str(len(set(users))) + ' user(s){rst} -> finger_users.txt')
		service.add_manual_command('finger: larger user list once the short one shows the service answers:',
			tool + ' -p {port} -U /usr/share/seclists/Usernames/Names/names.txt -t {address}')
