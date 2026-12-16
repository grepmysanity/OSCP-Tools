from autorecon.plugins import Report
from autorecon.config import config
import atexit, os, sys, threading, time

# Local addition 2026-12-05. Under `sudo autorecon` every file AutoRecon and its tools create is owned
# by root, so each results folder had to be chowned by hand. This hands the output folder back to the
# user who ran sudo (SUDO_UID / SUDO_GID): every INTERVAL seconds while the scan runs, and once more
# when AutoRecon exits (normal end, Ctrl-C, --timeout or an error; not after kill -9).
#
# Limits, so it can never re-own more than the scan's own output:
#  - Active only when running as root through sudo for a real scan (not for -l / -h / --version).
#  - Only the AutoRecon output folder (-o, default ./results), resolved to its real path. Refused when
#    that is "/", a top-level or system directory, /root, or the user's home folder or one of its parents.
#  - Only items currently owned by root are changed; files of any other user are left alone.
#  - Symlinks are re-owned themselves (lchown) and never followed; other filesystems mounted inside
#    the folder are skipped.
#  - Parent folders that this run created for -o inside the user's home (owned by root) are handed
#    back too, stopping at the first parent that root does not own.

INTERVAL = 60
ROOT_UID = 0          # owner that marks an item as created under sudo (a test hook)
NOT_A_SCAN = {'-l', '--list', '-h', '--help', '--version'}
SYSTEM = {'/root', '/home', '/tmp', '/var', '/var/tmp', '/usr', '/etc', '/opt', '/srv', '/mnt', '/media', '/boot',
          '/bin', '/sbin', '/lib', '/lib32', '/lib64', '/libx32', '/proc', '/sys', '/dev', '/run', '/snap'}

def _sudo_ids():
	uid, gid = os.environ.get('SUDO_UID', ''), os.environ.get('SUDO_GID', '')
	if os.geteuid() != 0 or not (uid.isdecimal() and gid.isdecimal()) or int(uid) == 0:
		return None
	return int(uid), int(gid)

IDS = _sudo_ids()
ACTIVE = IDS is not None and not (NOT_A_SCAN & set(sys.argv[1:]))
HOME = os.path.realpath(os.path.expanduser('~' + os.environ['SUDO_USER'])) if ACTIVE and os.environ.get('SUDO_USER') else None
_S = {'count': 0, 'refused': None, 'root': None, 'lock': threading.Lock()}

def output_root():
	"""The real path of the output folder if it may be re-owned, else None (reason kept in _S['refused'])."""
	out = config.get('output')
	if not out:
		return None
	# In single-target mode the run writes everything into <output>/<results dir>, while <output> is
	# just the directory the operator started in (config.toml sets it to '.'). Sweeping that whole
	# directory would reach past this scan's own output, which the limits above promise not to do --
	# and when it IS the home folder the sweep would be refused outright, leaving the results
	# root-owned. Narrow it to the folder this run actually created.
	name = config.get('results_dir_name') or 'scans'
	if config.get('single_target'):
		out = os.path.join(out, name)
	root = os.path.realpath(out)
	if not os.path.isdir(root):
		return None
	parts = [p for p in root.split('/') if p]
	reason = None
	if len(parts) < 2 or root in SYSTEM:
		reason = 'a top-level or system directory'
	elif root == '/root' or root.startswith('/root/'):
		reason = "inside root's home"
	elif HOME and (root == HOME or HOME.startswith(root + '/')):
		reason = 'your home folder or one of its parents'
	if reason:
		_S['refused'] = f'{root} is {reason}; not re-owned'
		return None
	_S['root'] = root
	return root

def _fix(path):
	"""Re-own one item if root owns it. Never follows a symlink. Returns 1 if changed."""
	try:
		st = os.lstat(path)
		if st.st_uid != ROOT_UID:
			return 0
		os.chown(path, IDS[0], IDS[1], follow_symlinks=False)
		return 1
	except OSError:
		return 0   # vanished or unchangeable: the next sweep or the final one tries again

def sweep():
	"""Hand the output folder (and root-created parents inside the user's home) back. Returns items changed."""
	if not ACTIVE:
		return 0
	with _S['lock']:
		root = output_root()
		if not root:
			return 0
		n = 0
		try:
			dev = os.lstat(root).st_dev
		except OSError:
			return 0
		for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
			try:
				if os.lstat(dirpath).st_dev != dev:
					dirnames[:] = []   # another filesystem mounted inside: leave it alone
					continue
			except OSError:
				continue
			n += _fix(dirpath)
			for name in filenames:
				n += _fix(os.path.join(dirpath, name))
			for name in dirnames:
				p = os.path.join(dirpath, name)
				if os.path.islink(p):
					n += _fix(p)   # os.walk does not descend into symlinked folders; re-own the link itself
		if HOME and root.startswith(HOME + '/'):
			parent = os.path.dirname(root)
			while parent != HOME and parent.startswith(HOME + '/'):
				changed = _fix(parent)
				if not changed:
					break
				n += changed
				parent = os.path.dirname(parent)
		_S['count'] += n
		return n

def _loop():
	while True:
		time.sleep(INTERVAL)
		sweep()

def _at_exit():
	sweep()
	if _S['refused']:
		print(f'[sudo-owner] {_S["refused"]}; chown it yourself if needed.', file=sys.stderr)
	elif _S['root'] and _S['count']:
		print(f'[sudo-owner] {_S["root"]}: {_S["count"]} item(s) handed back to uid {IDS[0]}.', file=sys.stderr)

if ACTIVE:
	threading.Thread(target=_loop, name='sudo-owner', daemon=True).start()
	atexit.register(_at_exit)


class SudoOwner(Report):

	def __init__(self):
		super().__init__()
		self.name = 'Output owner (sudo)'
		self.slug = 'sudo-owner'
		self.tags = ['default', 'report', 'local-addition']

	async def run(self, targets):
		# The periodic and exit sweeps run regardless of tag selection; this report only says what happened.
		if not ACTIVE:
			return
		n = sweep()
		if _S['refused']:
			self.warn(_S['refused'].replace('{', '{{').replace('}', '}}'))
		else:
			self.info(f'output re-owned to uid {IDS[0]} ({n} item(s) now; again every {INTERVAL} s and at exit)')
