"""Original release trust gate and denominator/exception-closure model."""
import copy
import json
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.exceptions import InvalidSignature
from common import canonical,digest,invoke

KEY=Ed25519PrivateKey.from_private_bytes(bytes(range(128,160)))


def release_gate(manifest,signature,artifact,*,expected_source,expected_context):
    KEY.public_key().verify(signature,canonical(manifest))
    if (manifest['source_sha256']!=expected_source or manifest['artifact_sha256']!=digest(artifact)
            or manifest['build_context']!=expected_context or manifest['tests']!='passed' or manifest['supplier']!='owned-teaching-source'):
        raise ValueError('release context/evidence mismatch')
    return True


def release_case(folder):
    folder.mkdir();source=Path(__file__).with_name('release_marker.py');artifact=folder/'release.py'
    # This teaching build is an exact source copy, not a reproducible compiled toolchain claim.
    artifact.write_bytes(source.read_bytes())
    tested=invoke(['python3','-I',artifact,'TEACH-42']);negative=invoke(['python3','-I',artifact,'changed'],expected=(2,))
    assert tested['stdout']=='MARKER 42\n' and negative['stdout']=='INPUT REJECTED\n'
    manifest={'source_sha256':digest(source),'artifact_sha256':digest(artifact),'build_context':'owned-copy-v1',
              'tests':'passed','supplier':'owned-teaching-source','dependency_inventory':['Python standard library (runtime not bundled)']}
    signature=KEY.sign(canonical(manifest));assert release_gate(manifest,signature,artifact,expected_source=digest(source),expected_context='owned-copy-v1')
    changed=folder/'changed-release.py';changed.write_bytes(artifact.read_bytes()+b'\n# changed fixture\n')
    wrong_signer=Ed25519PrivateKey.from_private_bytes(bytes(range(160,192)))
    cases={}
    for name,row,sig,build,context in [('changed_artifact',manifest,signature,changed,'owned-copy-v1'),
                                     ('wrong_signer',manifest,wrong_signer.sign(canonical(manifest)),artifact,'owned-copy-v1'),
                                     ('stale_build_context',manifest,signature,artifact,'owned-copy-v2'),
                                     ('changed_manifest',dict(manifest,tests='unexecuted'),signature,artifact,'owned-copy-v1')]:
        try:release_gate(row,sig,build,expected_source=digest(source),expected_context=context)
        except (ValueError,InvalidSignature):cases[name]='rejected before execution'
        else:raise AssertionError(name+' accepted')
    final=invoke(['python3','-I',artifact,'TEACH-42'])
    (folder/'release-manifest.json').write_bytes(canonical(manifest));(folder/'release.sig').write_bytes(signature)
    return {'status':'passed','manifest':manifest,'positive_test':tested,'negative_test':negative,
            'gate_rejections':cases,'after_gate_execution':final,
            'scope':'Actual original tiny source-copy build, test, signed manifest/context/hash verification and harmless child. Fixed public teaching signer is not independent trust, real CI hardening, full transitive SBOM, SLSA level, vendor assurance or release approval by a person.'}


def metrics(rows):
    valid=[r for r in rows if r['state'] in ('pass','fail')]
    attempted=len(rows);blocked=sum(r['state']=='blocked' for r in rows);errors=sum(r['state']=='error' for r in rows)
    if any(r['state'] not in ('pass','fail','blocked','error') for r in rows):raise ValueError('unknown state')
    passed=sum(r['state']=='pass' for r in valid)
    return {'attempted':attempted,'valid_evaluations':len(valid),'passed':passed,'failed':len(valid)-passed,
            'blocked':blocked,'errors':errors,'pass_fraction_among_valid':passed/len(valid) if valid else None,
            'valid_fraction_among_attempted':len(valid)/attempted if attempted else None,
            'scope':'Original generated evaluations; no organizational effectiveness or learner outcome.'}


def closure(row,now):
    if row.get('exception_expires',0)>now:return 'time-bounded accepted exception; open issue'
    required=('owner','same_case_id','original_failure','fixed_changed_case','allowed_positive','source_context','independent_reviewer')
    return 'eligible for reviewed closure in model' if all(row.get(k) for k in required) else 'open; missing retest/review evidence'


def assurance_case(folder):
    folder.mkdir();rows=[{'id':str(i),'state':state} for i,state in enumerate(['pass','pass','pass','fail','blocked','error'])]
    result=metrics(rows);assert (result['attempted'],result['valid_evaluations'],result['passed'])==(6,4,3)
    assert result['pass_fraction_among_valid']==.75 and result['valid_fraction_among_attempted']==4/6
    complete={'owner':'control-owner','same_case_id':'C42','original_failure':'original-C42',
              'fixed_changed_case':'fixed-C42','allowed_positive':'positive-C41','source_context':'owned-fixture',
              'independent_reviewer':'generated reviewer role'}
    cases={'current_exception':closure({'exception_expires':110},100),
           'expired_exception':closure({'exception_expires':99},100),
           'missing_positive':closure(dict(complete,allowed_positive=None),100),
           'missing_reviewer':closure(dict(complete,independent_reviewer=None),100),
           'complete_generated_record':closure(complete,100)}
    assert cases['current_exception'].endswith('open issue') and cases['expired_exception'].startswith('open;')
    (folder/'assurance-inputs.json').write_bytes(canonical({'evaluations':rows,'closure':complete}))
    return {'status':'passed','evidence_kind':'original generated metrics and closure eligibility model',
            'inputs':rows,'metrics':result,'closure_cases':cases,
            'scope':'Arithmetic and evidence-field eligibility only. All reviewer facts are generated: no independent reviewer/audit, verified organizational control effectiveness, accepted legal exception or actual issue closure.'}
