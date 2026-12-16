"""Run original B11–B16 owned fixtures into a new folder; install nothing."""
import argparse
from datetime import datetime,timezone
import json
import os
from pathlib import Path
import sys
import cryptography
from cryptography.hazmat.backends.openssl.backend import backend
import enterprise_lab,governance_lab,architecture_lab,identity_lab,recovery_lab,assurance_lab
from common import canonical,digest,environment

SOURCE=Path(__file__).resolve().parent


def normalize(value,output):
    if isinstance(value,str):return value.replace(str(output),'<run>').replace(str(SOURCE),'<source>')
    if isinstance(value,list):return [normalize(v,output) for v in value]
    if isinstance(value,dict):return {k:normalize(v,output) for k,v in value.items()}
    return value


def run(output,*,native_prefix=None,ansible_prefix=None):
    output=Path(output).resolve()
    if output.exists():raise ValueError('Use a new output folder; do not replace earlier evidence.')
    output.mkdir(parents=True)
    env=dict(os.environ)
    if native_prefix:
        libs=str(Path(native_prefix).resolve()/'usr/lib/x86_64-linux-gnu')
        env['LD_LIBRARY_PATH']=libs+os.pathsep+env.get('LD_LIBRARY_PATH','')
    record={'schema_version':1,'status':'passed','checked_at':datetime.now(timezone.utc).isoformat(timespec='seconds'),
            'environment':environment(),'cryptography':cryptography.__version__,'cryptography_backend':backend.openssl_version_text(),
            'source_files':{p.name:digest(p) for p in sorted(SOURCE.iterdir()) if p.is_file() and p.suffix in ['.py','.c','.sql']},
            'enterprise':{'ssh':enterprise_lab.ssh_case(output/'ssh'),
                          'kerberos':enterprise_lab.kerberos_case(output/'kerberos',native_prefix,env),
                          'artifacts':enterprise_lab.artifact_case(output/'artifacts',ansible_prefix,env),
                          'hops':enterprise_lab.hop_case()},
            'governance':governance_lab.run(output/'governance'),
            'architecture':{'keys':architecture_lab.key_case(output/'keys'),'tls':architecture_lab.tls_case(output/'tls'),
                            'protection_model':architecture_lab.model_case()},
            'identity':identity_lab.run(output/'identity'),
            'recovery':{'restore':recovery_lab.recovery_case(output/'recovery'),'incident':recovery_lab.incident_case(output/'incident')},
            'assurance':{'release':assurance_lab.release_case(output/'release'),'metrics':assurance_lab.assurance_case(output/'assurance')},
            'unexecuted':['Native Windows/AD/SQL Server/SQLCLR/linked servers, directory delegation/trust/forest and kiosk policies.',
                          'Remote Ansible, Artifactory API, native provisioning/federation/logout/refresh propagation and production PKI.',
                          'Production recovery/facility/IdP dependencies, independently held custody/signing keys, supplier/human audit and organizational effectiveness.',
                          'Current real browsers/devices/physical print, independent immediate/delayed learner trials and complete exam coverage.'],
            'cleanup':'Owned agent/KDC/HTTP children and sockets closed, threads joined, cache destroyed, SQLite connections closed and own configuration restored. Public generated artifacts/evidence retained. No global service/policy/installation or external target modified.'}
    record=normalize(record,output)
    record['artifact_files']={str(p.relative_to(output)):{'bytes':p.stat().st_size,'sha256':digest(p)}
                              for p in sorted(output.rglob('*')) if p.is_file()}
    (output/'b1116-run.json').write_text(json.dumps(record,indent=2)+'\n')
    return record


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path,required=True);parser.add_argument('--native-prefix');parser.add_argument('--ansible-prefix')
    r=run(**vars(parser.parse_args()))
    print(json.dumps({'status':r['status'],'checked_at':r['checked_at'],'sources':len(r['source_files']),
                      'MIT':r['enterprise']['kerberos']['status'],'Ansible':r['enterprise']['artifacts']['automation']['status'],
                      'fresh_local_recovery_ms':r['recovery']['restore']['fresh_restore']['actual_local_recovery_ms'],
                      'fresh_logical_rpo_seconds':r['recovery']['restore']['fresh_restore']['logical_data_loss_seconds'],
                      'artifact_files':len(r['artifact_files'])},indent=2))

if __name__=='__main__':main()
