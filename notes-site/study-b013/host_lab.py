"""Original local permission retests and narrow Windows evidence models, CC0-1.0.

Changes only a new temporary teaching directory; restores permissions before cleanup.
Windows XML/SDDL examples are generated, not measured Windows host observations.
"""
from pathlib import Path
from datetime import datetime
import ctypes
import ctypes.util
import errno
import hashlib
import json
import os
import re
import socket
import stat
import tempfile
import xml.etree.ElementTree as ET

USER = 'S-1-5-21-100-200-300-1100'
GROUP = 'S-1-5-21-100-200-300-2100'
ADMIN = 'S-1-5-32-544'
NS = '{http://schemas.microsoft.com/win/2004/08/events/event}'


def identity():
    values = {key: value.strip() for line in Path('/proc/self/status').read_text().splitlines() if ':' in line for key, value in [line.split(':', 1)]}
    context = None
    try: context = Path('/proc/self/attr/current').read_bytes().rstrip(b'\0\n').decode(errors='replace')
    except OSError: pass
    return {'effective_uid': os.geteuid(), 'effective_gid': os.getegid(), 'supplementary_groups': os.getgroups(),
            'capabilities': {key: values.get(key) for key in ['CapEff', 'CapPrm', 'CapBnd', 'CapAmb']},
            'no_new_privileges': values.get('NoNewPrivs'), 'seccomp_mode': values.get('Seccomp'),
            'uid_map': Path('/proc/self/uid_map').read_text().strip(), 'gid_map': Path('/proc/self/gid_map').read_text().strip(),
            'security_context_observed': context, 'mac_enforcement': 'Not established from this observation; an absent SELinux file is not proof that every MAC control is disabled.'}


class ACL:
    def __init__(self):
        name = ctypes.util.find_library('acl')
        if not name: raise OSError('libacl is unavailable; real ACL collection/retest is blocked.')
        self.lib = ctypes.CDLL(name, use_errno=True)
        self.lib.acl_from_text.argtypes = [ctypes.c_char_p]; self.lib.acl_from_text.restype = ctypes.c_void_p
        self.lib.acl_get_file.argtypes = [ctypes.c_char_p, ctypes.c_int]; self.lib.acl_get_file.restype = ctypes.c_void_p
        self.lib.acl_to_text.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_ssize_t)]; self.lib.acl_to_text.restype = ctypes.c_void_p
        self.lib.acl_set_file.argtypes = [ctypes.c_char_p, ctypes.c_int, ctypes.c_void_p]; self.lib.acl_set_file.restype = ctypes.c_int
        self.lib.acl_free.argtypes = [ctypes.c_void_p]; self.lib.acl_free.restype = ctypes.c_int

    def error(self):
        number = ctypes.get_errno(); return OSError(number, os.strerror(number))

    def get(self, path, default=False):
        pointer = self.lib.acl_get_file(os.fsencode(path), 0x4000 if default else 0x8000)
        if not pointer: raise self.error()
        text = None
        try:
            size = ctypes.c_ssize_t(); text = self.lib.acl_to_text(pointer, ctypes.byref(size))
            if not text: raise self.error()
            return ctypes.string_at(text, size.value).decode()
        finally:
            if text: self.lib.acl_free(text)
            self.lib.acl_free(pointer)

    def set(self, path, text, default=False):
        pointer = self.lib.acl_from_text(text.encode())
        if not pointer: raise self.error()
        try:
            if self.lib.acl_set_file(os.fsencode(path), 0x4000 if default else 0x8000, pointer): raise self.error()
        finally: self.lib.acl_free(pointer)


def probe(path, operation='read'):
    try:
        if operation == 'read': Path(path).read_bytes()
        elif operation == 'write':
            fd = os.open(path, os.O_WRONLY); os.close(fd)  # Test open, without altering evidence bytes.
        else: raise ValueError('Unsupported probe operation.')
        return {'status': 'allowed', 'operation': operation}
    except OSError as error:
        return {'status': 'denied' if error.errno in [errno.EACCES, errno.EPERM] else 'inconclusive', 'operation': operation, 'errno': error.errno, 'error': error.strerror}


def posix_acl_decision(entries, owner, file_group, uid, groups, requested):
    """Model one ACL permission check only; no MAC, capabilities or path traversal."""
    if requested not in range(1, 8): raise ValueError('Invalid requested rwx bit mask.')
    mask = entries.get('mask', 7)
    if uid == owner: rights, selected = entries['owner'], 'owner'
    elif str(uid) in entries.get('users', {}): rights, selected = entries['users'][str(uid)] & mask, 'named-user-and-mask'
    else:
        matching = ([entries['group']] if file_group in groups else []) + [v for key, v in entries.get('groups', {}).items() if int(key) in groups]
        if matching:
            rights = 0
            for value in matching: rights |= value
            rights &= mask; selected = 'matching-groups-and-mask'
        else: rights, selected = entries['other'], 'other'
    return {'status': 'allowed' if rights & requested == requested else 'denied', 'selected_class': selected, 'effective_bits': rights,
            'scope': 'ACL model only; the actual syscall and complete execution/path/MAC/capability context are separate.'}


def run_linux():
    actor = identity(); records = []
    with tempfile.TemporaryDirectory(prefix='b013-host-') as directory:
        root = Path(directory); target = root / 'teaching.txt'; target.write_bytes(b'unchanged teaching evidence\n'); target.chmod(0o600)
        acl = ACL(); original = acl.get(target); original_hash = hashlib.sha256(target.read_bytes()).hexdigest()
        try:
            records.append({'case': 'owner-read-baseline', 'mode': '0600', 'actual': probe(target)})
            target.chmod(0o040)
            records.append({'case': 'owner-no-read-group-read-does-not-fall-through', 'mode': '0040', 'actual': probe(target)})
            target.chmod(0o600)
            records.append({'case': 'owner-read-restored', 'mode': '0600', 'actual': probe(target)})
            # Use a mapped ID for the real ACL. Here only UID 0 is mapped, so
            # a named entry for UID 1001 fails; the current owner still uses
            # owner permissions rather than its additional named ACL entry.
            named_uid = os.geteuid()
            try:
                acl.set(target, 'user::rw-,user:1001:rw-,group::---,mask::r--,other::---')
                unmapped = {'status': 'set-accepted', 'uid': 1001}
            except OSError as error:
                unmapped = {'status': 'blocked', 'uid': 1001, 'errno': error.errno, 'error': error.strerror,
                            'interpretation': 'Unmapped-ID restriction inferred from namespace maps and successful mapped-ID controls; not a failed file-write test.'}
            acl.set(target, 'user::rw-,user:%d:rw-,group::---,mask::r--,other::---' % named_uid)
            restricted = acl.get(target)
            records.append({'case': 'acl-mask-and-owner-precedence', 'actual_acl_named_uid': named_uid, 'actual_acl': restricted, 'stat_mode': oct(stat.S_IMODE(target.stat().st_mode)),
                            'different_principal_model': posix_acl_decision({'owner': 6, 'group': 0, 'other': 0, 'users': {'1001': 6}, 'mask': 4}, 0, 0, 1001, [], 2),
                            'actual_owner_write': probe(target, 'write'), 'unmapped_id_attempt': unmapped,
                            'named_other_user_syscall': 'Unexecuted: this run preserves its actual effective identity.'})
            acl.set(target, 'user::rw-,user:%d:rw-,group::---,mask::rw-,other::---' % named_uid)
            records.append({'case': 'named-user-mask-changed', 'actual_acl': acl.get(target),
                            'different_principal_model': posix_acl_decision({'owner': 6, 'group': 0, 'other': 0, 'users': {'1001': 6}, 'mask': 6}, 0, 0, 1001, [], 2)})
            child = root / 'default-acl'; child.mkdir()
            acl.set(child, 'user::rwx,user:%d:rwx,group::---,mask::rwx,other::---' % named_uid, default=True)
            inherited = child / 'new.txt'; fd = os.open(inherited, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600); os.close(fd)
            records.append({'case': 'default-acl-limited-by-create-mode', 'create_mode': '0600', 'actual_default_acl': acl.get(child, True), 'actual_file_acl': acl.get(inherited), 'actual_mode': oct(stat.S_IMODE(inherited.stat().st_mode))})
            nested = root / 'traversal'; nested.mkdir(); inner = nested / 'readable.txt'; inner.write_bytes(b'visible only with directory search'); inner.chmod(0o644)
            nested.chmod(0o600)
            try: records.append({'case': 'readable-file-without-directory-search', 'actual': probe(inner)})
            finally: nested.chmod(0o700)
            records.append({'case': 'directory-search-restored', 'actual': probe(inner)})
        finally: acl.set(target, original)
        restored = acl.get(target) == original and hashlib.sha256(target.read_bytes()).hexdigest() == original_hash
        listener = socket.socket(); listener.settimeout(1); listener.bind(('127.0.0.1', 0)); listener.listen(1)
        address = listener.getsockname(); client = socket.create_connection(address, timeout=1)
        peer, remote = listener.accept(); peer.sendall(b'LOCAL-OK\n'); observed = client.recv(32)
        peer.close(); client.close(); listener.close()
        try:
            repeat = socket.create_connection(address, timeout=0.2); repeat.close(); closed = False
        except OSError: closed = True
        service = {'bind_address': list(address), 'application_response_hex': observed.hex(), 'listener_closed': closed,
                   'scope': 'Actual ephemeral user-owned loopback listener; no system service/firewall change or external reachability test.'}
    return {'status': 'passed' if restored and service['listener_closed'] else 'inconclusive', 'identity': actor,
            'permission_cases': records, 'original_acl_and_content_restored': restored, 'service': service,
            'temporary_directory_removed': not root.exists(), 'system_configuration_changed': False}


def transitive_groups(graph, member, *, complete=True):
    if not complete: return {'status': 'inconclusive', 'groups': [], 'reason': 'Directory membership snapshot is incomplete.'}
    if len(graph) > 64: raise ValueError('Group traversal bound exceeded.')
    found = {member}; changed = True
    while changed:
        changed = False
        for group, members in graph.items():
            if group not in found and any(m in found for m in members): found.add(group); changed = True
    return {'status': 'resolved-in-snapshot', 'groups': sorted(found - {member}), 'limit': 'Directory reachability is not proof of membership/enabled attributes in the current access token.'}


def sddl_access(sddl, token, requested=2, *, sacl_complete=True):
    """Limited file data-bit model, not Windows AccessCheck or effective access."""
    if requested not in [1, 2, 3, 32] or not sddl.startswith('D:'): raise ValueError('Unsupported access request or SDDL form.')
    if token.get('restricted') or not sacl_complete:
        return {'status': 'inconclusive', 'reason': 'Restricted token or uncollected SACL needs a real Windows access check.'}
    dacl, _, sacl = sddl.partition('S:')
    default_label, policy = 8192, 'NW'
    if sacl:
        match = re.fullmatch(r'\(ML;;(NW|NR|NX);;;(LW|ME|HI|SI)\)', sacl)
        if not match: return {'status': 'inconclusive', 'reason': 'Unsupported mandatory label form.'}
        policy, label = match.groups(); default_label = {'LW': 4096, 'ME': 8192, 'HI': 12288, 'SI': 16384}[label]
    if token['integrity'] < default_label and ((policy == 'NW' and requested & 2) or (policy == 'NR' and requested & 1) or (policy == 'NX' and requested & 32)):
        return {'status': 'denied', 'layer': 'mandatory-integrity-model', 'reason': policy + ' policy at a higher object integrity level.'}
    body = dacl[2:]
    matches = list(re.finditer(r'\((A|D);(ID)?;(0x[0-9a-fA-F]+);;;(S-[0-9-]+)\)', body))
    if ''.join(m.group(0) for m in matches) != body: return {'status': 'inconclusive', 'reason': 'Unsupported ACE, flags, SID alias or generic/object-specific rights.'}
    allow_sids = {token['user'], 'S-1-1-0'}; deny_sids = set(allow_sids)
    for group in token.get('groups', []):
        if group.get('enabled') or group.get('deny_only'): deny_sids.add(group['sid'])
        if group.get('enabled') and not group.get('deny_only'): allow_sids.add(group['sid'])
    remaining = requested; trace = []
    for match in matches:
        kind, inherited, mask, sid = match.groups(); bits = int(mask, 16)
        if bits & ~35: return {'status': 'inconclusive', 'reason': 'Rights outside read/write/execute teaching mask.'}
        relevant = bits & remaining
        if sid not in (deny_sids if kind == 'D' else allow_sids) or not relevant: continue
        trace.append({'type': kind, 'sid': sid, 'remaining_bits': remaining, 'inherited': bool(inherited)})
        if kind == 'D': return {'status': 'denied', 'layer': 'ordered-dacl-model', 'trace': trace}
        remaining &= ~bits
        if not remaining: return {'status': 'allowed-in-model', 'layer': 'ordered-dacl-model', 'trace': trace}
    return {'status': 'denied', 'layer': 'ordered-dacl-model', 'remaining_bits': remaining, 'trace': trace}


def parse_events(path):
    data = Path(path).read_bytes()
    if len(data) > 65536 or re.search(br'<!DOCTYPE|<!ENTITY', data, re.I): raise ValueError('Unsafe or oversized event XML.')
    root = ET.fromstring(data); events = root.findall(NS + 'Event') if root.tag == 'Events' else [root]
    if root.tag not in ['Events', NS + 'Event']: raise ValueError('Unsupported event XML root.')
    if len(events) > 32: raise ValueError('Event-count bound exceeded.')
    rows = []
    for event in events:
        system = event.find(NS + 'System')
        if system is None: raise ValueError('Missing event System.')
        time_created = system.find(NS + 'TimeCreated')
        timestamp = time_created.get('SystemTime') if time_created is not None else None
        if not timestamp: raise ValueError('Missing event timestamp.')
        parsed = datetime.fromisoformat(timestamp.replace('Z', '+00:00'))
        if parsed.tzinfo is None: raise ValueError('Event timestamp must include its timezone.')
        fields = {}
        for value in event.findall('.//' + NS + 'Data'):
            name = value.get('Name')
            if not name or name in fields: raise ValueError('Duplicate or absent event field name.')
            fields[name] = value.text or ''
        event_id, record_id, computer = [system.findtext(NS + name) for name in ['EventID', 'EventRecordID', 'Computer']]
        if not event_id or not record_id or not computer: raise ValueError('Missing event identity fields.')
        rows.append({'event_id': int(event_id), 'computer': computer,
                     'record_id': int(record_id), 'utc_time': parsed.isoformat(), 'fields': fields})
    return rows


def windows_cases(folder):
    folder = Path(folder); folder.mkdir(exist_ok=True)
    token = {'user': USER, 'integrity': 8192, 'restricted': False,
             'groups': [{'sid': GROUP, 'enabled': True, 'deny_only': False}, {'sid': ADMIN, 'enabled': False, 'deny_only': True}]}
    cases = [
        ('ordered-deny', 'D:(D;;0x2;;;' + GROUP + ')(A;;0x3;;;' + USER + ')S:(ML;;NW;;;ME)', token, 2),
        ('filtered-admin-is-deny-only', 'D:(A;;0x2;;;' + ADMIN + ')S:(ML;;NW;;;ME)', token, 2),
        ('integrity-no-write-up', 'D:(A;;0x3;;;' + USER + ')S:(ML;;NW;;;HI)', token, 2),
        ('read-with-higher-label', 'D:(A;;0x3;;;' + USER + ')S:(ML;;NW;;;HI)', token, 1),
        ('noncanonical-order', 'D:(A;;0x2;;;' + USER + ')(D;;0x2;;;' + GROUP + ')S:(ML;;NW;;;ME)', token, 2),
    ]
    results = [{'case': name, 'sddl': sddl, 'token': actor, 'requested_file_bits': rights,
                'result': sddl_access(sddl, actor, rights)} for name, sddl, actor, rights in cases]
    records = []
    definitions = [(4624, '2026-10-05T17:00:01Z', {'TargetUserSid': USER, 'TargetLogonId': '0x1234', 'LogonType': '3'}),
                   (4688, '2026-10-05T17:00:02Z', {'SubjectUserSid': USER, 'SubjectLogonId': '0x1234', 'NewProcessName': 'C:\\Teaching\\marker.exe'}),
                   (4625, '2026-10-05T17:00:03Z', {'TargetUserSid': USER, 'Status': '0xc000006d', 'SubStatus': '0xc000006a', 'LogonType': '3'})]
    for index, (event_id, timestamp, fields) in enumerate(definitions, 1):
        element = ET.Element(NS + 'Event'); system = ET.SubElement(element, NS + 'System')
        ET.SubElement(system, NS + 'EventID').text = str(event_id); ET.SubElement(system, NS + 'EventRecordID').text = str(index)
        ET.SubElement(system, NS + 'Computer').text = 'teaching-host.invalid'; ET.SubElement(system, NS + 'TimeCreated', {'SystemTime': timestamp})
        event_data = ET.SubElement(element, NS + 'EventData')
        for key, value in fields.items(): ET.SubElement(event_data, NS + 'Data', {'Name': key}).text = value
        records.append(element)
    root = ET.Element('Events'); root.extend(records); path = folder / 'windows-events.xml'; ET.ElementTree(root).write(path, encoding='utf-8', xml_declaration=True)
    (folder / 'windows-access.json').write_text(json.dumps(results, indent=2) + '\n')
    return {'status': 'model-checked', 'scope': 'Generated Windows event XML/limited SDDL and token models; no Windows kernel, event collector or live access check executed.',
            'access_cases': results, 'events': parse_events(path),
            'nested_group_snapshot': transitive_groups({GROUP: [USER, ADMIN], ADMIN: [GROUP]}, USER),
            'correlation_limit': 'Same computer, logon session ID and time can link collected events. Logon success and a process-create event do not establish permission on a separate target resource.'}
