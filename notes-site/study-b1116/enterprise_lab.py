"""Original owned SSH agent, MIT realm, local Ansible and permission-model cases."""
import ctypes
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import time
from common import canonical, digest, invoke


def ssh_case(folder):
    folder.mkdir()
    key = folder/'agent-key'
    invoke(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-C', 'PUBLIC-TEACHING-ONLY', '-f', key])
    message = folder/'message.txt'; message.write_bytes(b'PUBLIC TEACHING MARKER 42\n')
    wrong = folder/'changed.txt'; wrong.write_bytes(b'PUBLIC TEACHING MARKER 41\n')
    allowed = folder/'allowed-signers'
    allowed.write_text('teaching '+(folder/'agent-key.pub').read_text())
    sock = folder/'agent.sock'
    agent = subprocess.Popen(['ssh-agent', '-D', '-a', str(sock)], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    env = dict(os.environ, SSH_AUTH_SOCK=str(sock))
    agent_result={'status':'unexecuted'}
    try:
        deadline = time.monotonic()+3
        while not sock.exists() and agent.poll() is None and time.monotonic()<deadline:
            time.sleep(.02)
        if not sock.exists():
            error=agent.stderr.read().decode('utf-8','replace') if agent.poll() is not None else 'Owned agent readiness timeout'
            agent_result={'status':'blocked','exit_code':agent.poll(),'stderr':error,
                          'reason':'Owned OpenSSH agent Unix socket could not start; no agent-mediated signing or forwarding observed.'}
            # Preserve native OpenSSH file-signature controls without calling them agent results.
            signed=invoke(['ssh-keygen','-Y','sign','-f',key,'-n','teaching',message])
            signature=Path(str(message)+'.sig')
            args=['ssh-keygen','-Y','verify','-f',allowed,'-I','teaching','-n','teaching','-s',signature]
            accepted=invoke(args,data=message.read_bytes())
            changed=invoke(args,data=wrong.read_bytes(),expected=(255,))
            wrong_namespace=invoke([*args[:args.index('-n')+1],'other','-s',signature],data=message.read_bytes(),expected=(255,))
            allowed.write_text('other '+(folder/'agent-key.pub').read_text())
            removed=invoke(args,data=message.read_bytes(),expected=(255,))
            key.unlink()
            return {'status':'passed','client_version':invoke(['ssh','-V'])['stderr'].strip(),
                    'agent':agent_result,'file_signature':{'signed':signed,'accepted':accepted,'changed_message':changed,
                                                         'wrong_namespace':wrong_namespace,'removed_allowed_identity':removed},
                    'cleanup':{'agent_exited':True,'socket_absent':True},
                    'scope':'Actual OpenSSH direct-file signature/verification and signer/namespace/message controls. Agent attempt blocked by Unix-socket permission; no server login, agent signing/forwarding/constraints, kiosk escape or remote OS execution.'}
        added = invoke(['ssh-add', key], env=env)
        listed = invoke(['ssh-add', '-l'], env=env)
        # Delete our generated private file: -U forces signing through the agent.
        key.unlink()
        signed = invoke(['ssh-keygen', '-Y', 'sign', '-U', '-f', folder/'agent-key.pub', '-n', 'teaching', message], env=env)
        signature = Path(str(message)+'.sig')
        args = ['ssh-keygen','-Y','verify','-f',allowed,'-I','teaching','-n','teaching','-s',signature]
        accepted = invoke(args, data=message.read_bytes())
        changed = invoke(args, data=wrong.read_bytes(), expected=(255,))
        wrong_namespace = invoke([*args[:args.index('-n')+1], 'other', '-s', signature], data=message.read_bytes(), expected=(255,))
        invoke(['ssh-add', '-D'], env=env)
        no_key = invoke(['ssh-keygen','-Y','sign','-U','-f',folder/'agent-key.pub','-n','teaching',wrong], env=env, expected=(255,))
        empty = invoke(['ssh-add', '-l'], env=env, expected=(1,))
    finally:
        agent.terminate()
        agent.wait(timeout=3)
        if sock.exists(): sock.unlink()
    return {'status':'passed','client_version':invoke(['ssh','-V'])['stderr'].strip(),'agent':{'status':'passed','scope':'Actual agent-mediated signing only; no forwarding.'},
            'added':added,'listed':listed,'signed':signed,'accepted':accepted,
            'changed_message':changed,'wrong_namespace':wrong_namespace,'after_key_removal':no_key,
            'empty_agent':empty,'private_file_deleted_before_signing':True,
            'cleanup':{'agent_exited':agent.poll() is not None,'socket_absent':not sock.exists()},
            'scope':'Actual OpenSSH agent-mediated signature/verification and removal. No SSH server login, agent forwarding, destination constraints, kiosk escape or remote OS execution.'}


def kerberos_case(folder, prefix, runtime_env):
    if not prefix: return {'status':'unexecuted','reason':'Supply an existing MIT Kerberos prefix; no packages are installed.'}
    folder.mkdir(); prefix=Path(prefix).resolve()
    # Reserve a fresh high TCP port; KDC binds loopback only in its explicit profile.
    with socket.socket() as reservation:
        reservation.bind(('127.0.0.1',0)); port=reservation.getsockname()[1]
    conf=folder/'krb5.conf'; profile=folder/'kdc.conf'; realm='TEACHING.INVALID'
    conf.write_text(f'''[libdefaults]
 default_realm = {realm}
 dns_lookup_kdc = false
 dns_lookup_realm = false
 rdns = false
 udp_preference_limit = 1
[realms]
 {realm} = {{
  kdc = 127.0.0.1:{port}
 }}
''')
    modules=prefix/'usr/lib/x86_64-linux-gnu/krb5/plugins/kdb'
    profile.write_text(f'''[kdcdefaults]
 kdc_listen = 127.0.0.1:{port}
 kdc_tcp_listen = 127.0.0.1:{port}
[realms]
 {realm} = {{
  database_name = {folder}/principal
  key_stash_file = {folder}/stash
  acl_file = {folder}/kadm5.acl
  default_principal_flags = +preauth
  max_life = 5m
  max_renewable_life = 10m
 }}
[dbmodules]
 db_module_dir = {modules}
[logging]
 kdc = FILE:{folder}/kdc.log
''')
    env=dict(runtime_env, KRB5_CONFIG=str(conf), KRB5_KDC_PROFILE=str(profile),
             KRB5CCNAME='FILE:'+str(folder/'ccache'))
    kdb=prefix/'usr/sbin/kdb5_util'; admin=prefix/'usr/sbin/kadmin.local'
    def client_tool(name):
        plain=prefix/'usr/bin'/name
        return plain if plain.is_file() else prefix/'usr/bin'/(name+'.mit')
    kinit=client_tool('kinit');klist=client_tool('klist');kvno=client_tool('kvno');destroy=client_tool('kdestroy')
    created=invoke([kdb,'create','-r',realm,'-s','-P','PUBLIC-TEACHING-MASTER-42'],env=env)
    commands=[]
    def query(text):
        row=invoke([admin,'-r',realm,'-q',text],env=env)
        if 'not found' in row['stderr'] or 'while ' in row['stderr']: raise RuntimeError(json.dumps(row))
        commands.append(row); return row
    actor='learner@'+realm; service='HTTP/localhost@'+realm
    query('addprinc -randkey '+actor); query('addprinc -randkey '+service)
    query('ktadd -norandkey -k '+str(folder/'old.keytab')+' '+actor)
    log=open(folder/'daemon-output.txt','wb')
    kdc=subprocess.Popen([prefix/'usr/sbin/krb5kdc','-n','-r',realm,'-P',folder/'kdc.pid'],env=env,stdout=log,stderr=log)
    try:
        deadline=time.monotonic()+4
        while time.monotonic()<deadline:
            if kdc.poll() is not None: raise RuntimeError((folder/'daemon-output.txt').read_text())
            try:
                with socket.create_connection(('127.0.0.1',port),timeout=.1):break
            except OSError: time.sleep(.03)
        else: raise RuntimeError('Owned KDC not ready')
        keytab=invoke([klist,'-k',folder/'old.keytab'],env=env)
        tgt=invoke([kinit,'-k','-t',folder/'old.keytab',actor],env=env)
        issued=invoke([kvno,service],env=env)
        tickets=invoke([klist],env=env)
        query('cpw -randkey '+actor)
        invoke([destroy],env=env)
        stale=invoke([kinit,'-k','-t',folder/'old.keytab',actor],env=env,expected=(1,))
        query('ktadd -norandkey -k '+str(folder/'new.keytab')+' '+actor)
        fresh=invoke([kinit,'-k','-t',folder/'new.keytab',actor],env=env)
        fresh_keys=invoke([klist,'-k',folder/'new.keytab'],env=env)
        invoke([destroy],env=env)
        absent=invoke([klist],env=env,expected=(1,))
        assert 'krbtgt/'+realm in tickets['stdout'] and service in tickets['stdout']
        assert not (folder/'ccache').exists()
    finally:
        kdc.terminate();kdc.wait(timeout=3);log.close()
    try:
        socket.create_connection(('127.0.0.1',port),timeout=.2).close()
        raise AssertionError('Owned KDC remained reachable')
    except (ConnectionRefusedError, TimeoutError):pass
    return {'status':'passed','version':invoke([klist,'-V'],env=env)['stdout'].strip(),
            'database_creation':created,'admin_queries':commands,'old_keytab':keytab,'tgt':tgt,
            'service_ticket':issued,'ticket_list':tickets,'rotated_stale_keytab':stale,
            'rotated_fresh_keytab':fresh,'new_keytab':fresh_keys,'after_destroy':absent,
            'cleanup':{'kdc_exited':True,'loopback_closed':True,'cache_absent':True},
            'scope':'Actual private MIT realm, keytab authentication, TGT/service-ticket issuance, key rotation and cache destruction. No accepting Kerberos application/GSSAPI service, AD delegation/trust/forest, cache theft or remote authorization observed.'}


def artifact_case(folder, ansible_prefix=None, env=None):
    folder.mkdir(); env=dict(os.environ) if env is None else env.copy()
    source=Path(__file__).with_name('marker.c'); library=folder/'marker.so'
    build=invoke(['gcc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror',source,'-o',library])
    expected=digest(library)
    inventory={'sha256':expected,'owner':'teaching-owner','purpose':'return-42','path':'marker.so'}
    (folder/'artifact-manifest.json').write_bytes(canonical(inventory))
    def load_owned(path, expected_hash):
        if path.resolve().parent!=folder.resolve() or digest(path)!=expected_hash:raise ValueError('artifact identity rejected')
        module=ctypes.CDLL(str(path.resolve()));module.teaching_marker.restype=ctypes.c_int
        module.teaching_marker.argtypes=[ctypes.c_int]
        return module.teaching_marker(40),module.teaching_marker(39)
    marker,changed=load_owned(library,expected)
    assert (marker,changed)==(42,41)
    bad=folder/'changed.so';bad.write_bytes(library.read_bytes()+b'changed')
    try:load_owned(bad,expected)
    except ValueError: tampered='rejected before load'
    else:raise AssertionError('tampered artifact accepted')
    automation={'status':'unexecuted','reason':'Existing Ansible prefix not supplied.'}
    if ansible_prefix:
        py=Path(ansible_prefix)/'usr/lib/python3/dist-packages'
        env['PYTHONPATH']=str(py)+os.pathsep+env.get('PYTHONPATH','')
        env['ANSIBLE_LOCAL_TEMP']=str(folder/'ansible-tmp');env['ANSIBLE_REMOTE_TEMP']=str(folder/'remote-tmp')
        env['ANSIBLE_NOCOLOR']='1';env['ANSIBLE_CONFIG']=str(folder/'ansible.cfg')
        (folder/'ansible.cfg').write_text('[defaults]\nretry_files_enabled = False\nhost_key_checking = True\n')
        destination=folder/'managed-marker.txt';play=folder/'owned.yml'
        play.write_text('- hosts: localhost\n  connection: local\n  gather_facts: false\n  tasks:\n    - name: Write only the owned public marker\n      ansible.builtin.copy:\n        content: "PUBLIC TEACHING 42\\n"\n        dest: "'+str(destination)+'"\n        mode: "0600"\n')
        argv=['python3',str(Path(ansible_prefix)/'usr/bin/ansible-playbook'),'-i','localhost,',str(play),'-e','ansible_python_interpreter='+str(Path(shutil.which('python3')).resolve())]
        before=invoke([*argv,'--check'],env=env,timeout=30);absent=not destination.exists()
        applied=invoke(argv,env=env,timeout=30)
        repeat=invoke(argv,env=env,timeout=30)
        after=invoke([*argv,'--check'],env=env,timeout=30)
        assert absent and destination.read_bytes()==b'PUBLIC TEACHING 42\n'
        assert 'changed=1' in before['stdout'] and 'changed=1' in applied['stdout']
        assert 'changed=0' in repeat['stdout'] and 'changed=0' in after['stdout']
        automation={'status':'passed','version':invoke(['python3',str(Path(ansible_prefix)/'usr/bin/ansible-playbook'),'--version'],env=env)['stdout'],
                    'check_before':before,'absent_after_check':absent,'applied':applied,'repeat':repeat,'check_after':after,
                    'result_sha256':digest(destination),'scope':'Actual Ansible local copy module/check prediction/application/idempotence only. No remote inventory, become, Artifactory API or kiosk policy executed.'}
        for name in ['ansible-tmp','remote-tmp']:
            temporary=folder/name
            if temporary.exists():shutil.rmtree(temporary)
    return {'status':'passed','compiler':invoke(['gcc','--version'])['stdout'].splitlines()[0],
            'build':build,'library_sha256':expected,'marker':marker,'changed_operand':changed,
            'tampered_artifact':tampered,'automation':automation,
            'scope':'Actual own GCC shared-library load of one reviewed return-42 function and hash control. Hash-only manifest is integrity evidence, not trusted producer identity or a vendor repository permission.'}


def hop_decision(hop):
    required={'actor','service','operation','required_right','held_rights','fresh_context','service_capable'}
    if not required.issubset(hop) or hop['service_capable'] is None:return 'inconclusive'
    if not hop['fresh_context']:return 'stale context'
    if not hop['service_capable']:return 'unsupported service operation'
    return 'permitted in model' if hop['required_right'] in hop['held_rights'] else 'denied in model'


def hop_case():
    base={'actor':'report-user','service':'SQL-A','operation':'SELECT teaching.report',
          'required_right':'read-report','held_rights':['read-report'],'fresh_context':True,'service_capable':True}
    variants=[('read',base,'permitted in model'),('impersonation',dict(base,operation='EXECUTE AS LOGIN',required_right='impersonate-login'),'denied in model'),
              ('linked RPC',dict(base,service='SQL-B',operation='RPC teaching.marker',service_capable=False),'unsupported service operation'),
              ('unknown directory capability',dict(base,service='directory',service_capable=None),'inconclusive'),
              ('stale session',dict(base,fresh_context=False),'stale context')]
    rows=[]
    for name,hop,expected in variants:
        result=hop_decision(hop);assert result==expected
        rows.append({'case':name,'input':hop,'result':result})
    return {'status':'passed','evidence_kind':'original explicit permission model','cases':rows,
            'scope':'No SQL Server, SQLCLR, linked-server RPC, directory ACL/delegation/trust/forest or kiosk platform was executed. Model capabilities are supplied facts, not discovered native configuration.'}
