"""CC0-1.0. Deliberately narrow path-rule MODEL, not Windows enforcement."""
import fnmatch
import ntpath


def evaluate(path, rules, *, enforcement='enforced', principal='TEACHING-USER'):
    if enforcement not in ['enforced', 'audit']:
        return {'result': 'inconclusive', 'reason': 'Unsupported enforcement state.'}
    if not isinstance(path, str) or not ntpath.isabs(path) or not rules:
        return {'result': 'inconclusive', 'reason': 'No supported absolute-path/collection context.'}
    matches = []
    for rule in rules:
        if set(rule) != {'id', 'action', 'path', 'except', 'principal'} or rule['action'] not in ['allow', 'deny']:
            return {'result': 'inconclusive', 'reason': 'Only explicit path rules are modeled; no publisher/hash/collection/token engine.'}
        if rule['principal'] not in [principal, 'Everyone']:
            continue
        candidate = ntpath.normpath(path).lower()
        if fnmatch.fnmatchcase(candidate, rule['path'].lower()) and not any(fnmatch.fnmatchcase(candidate, ex.lower()) for ex in rule['except']):
            matches.append(rule)
    denied = any(r['action'] == 'deny' for r in matches)
    allowed = any(r['action'] == 'allow' for r in matches)
    decision = 'deny' if denied or not allowed else 'allow'
    return {'result': 'model-' + decision, 'enforcement': enforcement, 'matched': [r['id'] for r in matches], 'would_block': decision == 'deny', 'actual_execution': 'unexecuted', 'reason': 'Explicit deny precedence' if denied else 'Explicit allow' if allowed else 'No allow in this modeled nonempty collection'}


RULES = [
    {'id': 'allow-teaching', 'action': 'allow', 'path': r'C:\Teaching\*', 'except': [r'C:\Teaching\Untrusted\*'], 'principal': 'Everyone'},
    {'id': 'deny-probe', 'action': 'deny', 'path': r'C:\Teaching\Denied\*', 'except': [], 'principal': 'TEACHING-USER'}]


def run():
    cases = {'allow': evaluate(r'C:\Teaching\ManagedMarker.exe', RULES),
             'exception': evaluate(r'C:\Teaching\Untrusted\ManagedMarker.exe', RULES),
             'deny_precedes_allow': evaluate(r'C:\Teaching\Denied\ManagedMarker.exe', RULES),
             'audit': evaluate(r'C:\Teaching\Denied\ManagedMarker.exe', RULES, enforcement='audit'),
             'unsupported_publisher': evaluate(r'C:\Teaching\ManagedMarker.exe', [{'publisher': 'Teaching'}]),
             'different_principal': evaluate(r'C:\Teaching\Denied\ManagedMarker.exe', RULES, principal='OTHER-USER')}
    assert [cases[k]['result'] for k in ['allow', 'exception', 'deny_precedes_allow', 'audit', 'unsupported_publisher', 'different_principal']] == ['model-allow', 'model-deny', 'model-deny', 'model-deny', 'inconclusive', 'model-allow']
    return {'status': 'passed', 'kind': 'offline narrow model only', 'rules': RULES, 'cases': cases, 'unsupported': ['native Windows enforcement', 'publisher/hash rules', 'real token groups', 'path alias/reparse points', 'App Control', 'CLM', 'AMSI', 'Office trust decisions'], 'policy_changes': 0}
