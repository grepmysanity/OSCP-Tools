"""Compile and execute the original bounded research lab. CC0-1.0.

Usage: python3 run_lab.py --output my-research-run
Requires Linux/POSIX, Python 3.10+, GCC with ASan, matching gcov and readelf.
Creates a new output folder; builds are temporary, no package install/network.
"""
from pathlib import Path
from collections import Counter
from datetime import datetime, timezone
import argparse
import gzip
import hashlib
import json
import os
import platform
import shutil
import tempfile
from bounded_io import execute
from campaign import cases, classify, explore, fault_signature, frame, minimize

LAB = Path(__file__).resolve().parent
COMMON = ['-std=c11', '-Wall', '-Wextra', '-Werror', '-O0', '-g',
          '-fno-omit-frame-pointer', '-fstack-protector-strong',
          '-Wl,-z,relro,-z,now']


def checked(argv, *, cwd, env=None):
    record = execute(argv, cwd=cwd, timeout=30, max_output=1048576, env=env)
    if record['status'] != 'completed' or record['exit_code'] != 0:
        raise RuntimeError('Required command failed: ' + ' '.join(argv) + '\n' + record['stderr_text'])
    return record


def coverage(build, data_items):
    for file in build.glob('*.gcda'): file.unlink()
    for data in data_items:
        result = execute([str(build / 'target-coverage')], data, cwd=build)
        if classify(result) not in ['accepted', 'protocol-rejection']:
            raise RuntimeError('Invalid coverage-run result: ' + classify(result))
    checked(['gcov', '--json-format', '-b', '-c', 'target-coverage-protocol.gcno'], cwd=build)
    raw = json.loads(gzip.decompress((build / 'target-coverage-protocol.gcov.json.gz').read_bytes()))
    source = next(f for f in raw['files'] if Path(f['file']).name == 'protocol.c')
    lines = source['lines']
    hit_lines = {r['line_number'] for r in lines if r['count'] > 0}
    hit_branches = {(r['line_number'], i) for r in lines for i, b in enumerate(r.get('branches', [])) if b['count'] > 0}
    summary = {'tool_version': raw['gcc_version'], 'source': 'protocol.c', 'build': 'target-coverage (-DFIXED, --coverage, -O0)',
               'executable_lines': len(lines), 'executed_lines': len(hit_lines),
               'branch_arcs': sum(len(r.get('branches', [])) for r in lines),
               'taken_branch_arcs': len(hit_branches), 'hit_line_numbers': sorted(hit_lines),
               'hit_branch_keys': [list(b) for b in sorted(hit_branches)],
               'missing_line_numbers': sorted(r['line_number'] for r in lines if r['count'] == 0),
               'rows': lines}
    return summary


def features(summary):
    return {('line', n) for n in summary['hit_line_numbers']} | {('branch', *b) for b in summary['hit_branch_keys']}


def measured_corpus(build):
    generated = cases()
    seed = coverage(build, [data for _, data in generated[:2]])
    expanded = coverage(build, [data for _, data in generated])
    measured = {name: features(coverage(build, [data])) for name, data in generated}
    remaining = set().union(*measured.values())
    selected = []
    while remaining:
        # Stable tie breaking by original case order.
        best = max((n for n, _ in generated if n not in selected), key=lambda n: len(measured[n] & remaining))
        if not measured[best] & remaining: raise RuntimeError('Corpus union could not be preserved.')
        selected.append(best); remaining -= measured[best]
    distilled = coverage(build, [data for name, data in generated if name in selected])
    if features(distilled) != features(expanded): raise RuntimeError('Distilled coverage did not preserve measured union.')
    return {'initial_seeds': seed, 'expanded_cases': expanded, 'distilled': distilled,
            'selected_names': selected, 'original_case_count': len(generated),
            'selected_case_count': len(selected), 'measured_union_preserved': True,
            'newly_executed_lines': sorted(set(expanded['hit_line_numbers']) - set(seed['hit_line_numbers'])),
            'scope': 'GCC source lines and branch arcs on the separate fixed build; not AFL edge coverage, path coverage, attack surface completeness or feedback-guided generation.'}


def run(output):
    if output.exists(): raise ValueError('Use a new output folder to preserve earlier evidence.')
    for tool in ['gcc', 'gcov', 'readelf']:
        if not shutil.which(tool): raise ValueError('Required tool unavailable: ' + tool)
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='encyclopedia-research-') as temp:
        build = Path(temp)
        shutil.copyfile(LAB / 'protocol.c', build / 'protocol.c')
        commands = []
        for name, flags in [('target-asan', ['-fno-pie', '-no-pie', '-fsanitize=address']),
                            ('target-fixed', ['-DFIXED', '-fno-pie', '-no-pie', '-fsanitize=address']),
                            ('target-coverage', ['-DFIXED', '--coverage'])]:
            commands.append(checked(['gcc', *COMMON, *flags, 'protocol.c', '-o', name], cwd=build))
        versions = {tool: checked([tool, '--version'], cwd=build)['stdout_text'].splitlines()[0]
                    for tool in ['gcc', 'gcov', 'readelf']}
        env = dict(os.environ, ASAN_OPTIONS='detect_leaks=0:halt_on_error=1:exitcode=86:symbolize=1')
        target, fixed = build / 'target-asan', build / 'target-fixed'
        good = frame(b'ABCD')
        changed = frame(b'B\0C\xff')
        original = frame(b'A' * 32)
        broken = b'HELLO\nDATA 9\n' + b'A' * 8 + b'\nQUIT\n'
        runs = {
            'accepted-control': execute([str(target)], good, env=env),
            'changed-binary-bytes': execute([str(target)], changed, env=env),
            'framing-rejection': execute([str(target)], broken, env=env),
            'original-fault': execute([str(target)], original, env=env),
            'timeout': execute([str(fixed), '--stall'], good, timeout=.05, env=env),
            'output-limit': execute([str(fixed), '--noise'], good, max_output=512, env=env),
            'missing-tool': execute([str(build / 'absent-target')], good, env=env),
        }
        for key, expected_status in [('timeout', 'timeout'), ('output-limit', 'output-limit'), ('missing-tool', 'launch-error')]:
            if runs[key]['status'] != expected_status:
                raise RuntimeError('Required bounded-I/O condition not observed: ' + key)
        if classify(runs['accepted-control']) != 'accepted' or classify(runs['framing-rejection']) != 'protocol-rejection':
            raise RuntimeError('Controls failed; do not interpret fuzzing output.')
        if not fault_signature(runs['original-fault']): raise RuntimeError('ASan did not produce the expected same-fault oracle.')
        campaign = explore(target, env=env)
        if any(r['classification'] == 'unclassified-exit' for r in campaign):
            raise RuntimeError('An unclassified exit prevents a valid campaign claim.')
        reduced, reduction = minimize(target, original, env=env)
        patch_runs = {name: execute([str(fixed)], data, env=env)
                      for name, data in [('accepted-control', good), ('changed-binary-bytes', changed),
                                         ('original-fault', original), ('minimized-fault', reduced),
                                         ('boundary-8', frame(b'A' * 8)), ('changed-long-10', frame(b'B' * 10))]}
        expected = {'accepted-control': 'accepted', 'changed-binary-bytes': 'accepted', 'boundary-8': 'accepted',
                    'original-fault': 'protocol-rejection', 'minimized-fault': 'protocol-rejection', 'changed-long-10': 'protocol-rejection'}
        if any(classify(patch_runs[n]) != expected[n] for n in expected): raise RuntimeError('Patch retest failed.')
        cov = measured_corpus(build)
        if not cov['newly_executed_lines']: raise RuntimeError('Expanded cases did not exercise new source lines.')
        elf = {name: checked(['readelf', '-W', '-h', '-l', '-d', name], cwd=build)['stdout_text']
               for name in ['target-asan', 'target-fixed', 'target-coverage']}
        disassembly = checked(['objdump', '-d', '--disassemble=consume_data', 'target-asan'], cwd=build)['stdout_text'] if shutil.which('objdump') else None
        if disassembly is not None:
            versions['objdump'] = checked(['objdump', '--version'], cwd=build)['stdout_text'].splitlines()[0]
        report = {'schema_version': 1, 'status': 'passed', 'checked_at': datetime.now(timezone.utc).isoformat(timespec='seconds'),
                  'environment': {'system': platform.system(), 'release': platform.release(), 'machine': platform.machine(),
                                  'python': platform.python_version(), 'libc': list(platform.libc_ver()), 'versions': versions,
                                  'effective_uid': os.geteuid(), 'effective_gid': os.getegid(),
                                  'privileged_run': os.geteuid() == 0},
                  'scope': 'Actual local compilation and execution of an original toy byte parser. No network, authentication, shellcode, instruction-pointer control, mitigation bypass or debugger execution.',
                  'builds': {name: {'sha256': hashlib.sha256((build / name).read_bytes()).hexdigest(), 'elf_observation': elf[name]}
                             for name in elf}, 'source_sha256': hashlib.sha256((build / 'protocol.c').read_bytes()).hexdigest(),
                  'source_files': {name: hashlib.sha256((LAB / name).read_bytes()).hexdigest()
                                   for name in ['protocol.c', 'bounded_io.py', 'campaign.py', 'run_lab.py']},
                  'compile_commands': commands, 'asan_options': env['ASAN_OPTIONS'], 'bounded_io_runs': runs,
                  'campaign': campaign, 'campaign_counts': dict(Counter(r['classification'] for r in campaign)),
                  'reduction': reduction, 'patch_runs': patch_runs, 'coverage': cov,
                  'consume_data_disassembly': disassembly,
                  'unexecuted_tools': ['AFL++', 'boofuzz', 'GDB', 'WinDbg'],
                  'cleanup': 'Temporary compiler outputs removed after this run. Evidence/artifacts retained in the chosen new output folder.'}
        # Keep portable evidence readable without exposing ephemeral local paths.
        encoded = json.dumps(report, indent=2, ensure_ascii=False).replace(str(build), '<build>').replace(str(LAB), '<lab>')
        output.mkdir()
        (output / 'research-run.json').write_text(encoded + '\n')
        inputs = {'benign.bin': good, 'changed-bytes.bin': changed, 'long.bin': original,
                  'broken-framing.bin': broken, 'minimized.bin': reduced, 'boundary.bin': frame(b'A' * 8)}
        for name, data in inputs.items(): (output / name).write_bytes(data)
        manifest = {name: {'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest()} for name, data in inputs.items()}
        (output / 'input-manifest.json').write_text(json.dumps(manifest, indent=2) + '\n')
        return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    try:
        report = run(args.output.resolve())
        print(json.dumps({'status': report['status'], 'environment': report['environment'],
                          'campaign_counts': report['campaign_counts'],
                          'minimized_payload_bytes': report['reduction']['payload_bytes'],
                          'seed_executed_lines': report['coverage']['initial_seeds']['executed_lines'],
                          'expanded_executed_lines': report['coverage']['expanded_cases']['executed_lines'],
                          'distilled_cases': report['coverage']['selected_case_count']}, indent=2))
        return 0
    except (OSError, ValueError, RuntimeError) as error:
        print(json.dumps({'status': 'inconclusive', 'reason': str(error)})); return 2


if __name__ == '__main__': raise SystemExit(main())
