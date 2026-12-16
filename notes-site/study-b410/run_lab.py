"""CC0-1.0. Execute finite owned B04–B10 fixtures into a new folder.

Core: Linux x86-64 little-endian, Python 3.10+, GCC, GNU binutils,
cryptography 46 compatible API, reportlab and pypdf. Optional existing Clang,
GDB and Mono paths enable additional actual checks. No dependencies installed.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import resource
import shutil
import struct
import subprocess
import sys
import tempfile

import crypto_lab
import loopback_lab
import metadata_lab
import policy_lab

SOURCE = Path(__file__).resolve().parent


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def child_limits():
    _, hard = resource.getrlimit(resource.RLIMIT_CORE)
    resource.setrlimit(resource.RLIMIT_CORE, (0, hard))


def invoke(args, *, expected=(0,), env=None):
    result = subprocess.run([str(a) for a in args], capture_output=True, text=True, timeout=15, env=env, preexec_fn=child_limits)
    if len(result.stdout)+len(result.stderr) > 512000:
        raise ValueError('Subprocess output exceeds the teaching cap.')
    if result.returncode not in expected:
        raise RuntimeError('Owned child failed: '+Path(str(args[0])).name+'\n'+result.stdout+result.stderr)
    return {'exit_code': result.returncode, 'stdout': result.stdout, 'stderr': result.stderr}


def pe_header(data):
    if len(data) < 64 or len(data) > 1024*1024 or data[:2] != b'MZ':
        raise ValueError('Unsupported bounded PE input.')
    offset = struct.unpack_from('<I', data, 60)[0]
    if offset+24 > len(data) or data[offset:offset+4] != b'PE\0\0':
        raise ValueError('PE header missing or truncated.')
    machine, count, _, _, _, optional_size, _ = struct.unpack_from('<HHIIIHH', data, offset+4)
    start = offset+24
    if machine != 0x8664 or not 1 <= count <= 16 or optional_size < 112 or start+optional_size+40*count > len(data):
        raise ValueError('Only bounded AMD64 PE32+ is supported.')
    if struct.unpack_from('<H', data, start)[0] != 0x20b:
        raise ValueError('PE32+ required.')
    entry = struct.unpack_from('<I', data, start+16)[0]
    base = struct.unpack_from('<Q', data, start+24)[0]
    flags = struct.unpack_from('<H', data, start+70)[0]
    sections = []
    for i in range(count):
        at = start+optional_size+40*i
        name = data[at:at+8].split(b'\0', 1)[0].decode('ascii')
        size, rva, raw_size, raw_at = struct.unpack_from('<IIII', data, at+8)
        if raw_size and raw_at+raw_size > len(data):
            raise ValueError('Section raw bytes truncated.')
        sections.append({'name': name, 'rva': rva, 'virtual_size': size, 'raw_size': raw_size, 'raw_offset': raw_at, 'characteristics': struct.unpack_from('<I', data, at+36)[0]})
    return {'machine': 'AMD64', 'format': 'PE32+', 'entry_rva': entry, 'preferred_image_base': base, 'preferred_entry_va': base+entry, 'dll_characteristics': flags, 'dynamic_base_flag': bool(flags & 0x40), 'nx_compat_flag': bool(flags & 0x100), 'sections': sections, 'runtime_execution': 'unexecuted on Windows'}


def rva_to_offset(header, rva):
    for section in header['sections']:
        relative = rva-section['rva']
        if 0 <= relative < section['raw_size']:
            return section['raw_offset']+relative
    raise ValueError('RVA has no checked physical section bytes.')


def native_case(output, *, compiler='gcc', gdb=None, clang=None, env=None):
    build = output/'native'; build.mkdir()
    abi, memory = build/'abi-probe', build/'memory-probe'
    flags = ['-std=c11', '-g', '-O0', '-Wall', '-Wextra', '-Werror', '-fstack-protector-strong', '-fPIE', '-pie', '-Wl,-z,noexecstack', '-Wl,-z,relro,-z,now']
    invoke([compiler, *flags, SOURCE/'abi_probe.c', '-o', abi], env=env)
    invoke([compiler, *flags, SOURCE/'memory_probe.c', SOURCE/'chain.S', '-o', memory], env=env)
    cases = {'abi': invoke([abi], env=env),
             'original_boundary': invoke([abi, 'original', '8'], env=env),
             'original_changed': invoke([abi, 'original', '9'], env=env),
             'fixed_changed': invoke([abi, 'fixed', '9'], expected=(10,), env=env),
             'fixed_boundary': invoke([abi, 'fixed', '8'], env=env),
             'malformed_length': invoke([abi, 'fixed', '17'], expected=(2,), env=env),
             'rx': invoke([memory, 'rx'], env=env),
             'nx': invoke([memory, 'nx'], expected=(-11,), env=env),
             'chain_replays': [invoke([memory, 'chain'], env=env) for _ in range(3)],
             'chain_changed': invoke([memory, 'changed'], env=env)}
    assert cases['abi']['stdout'].strip() == 'ms_abi=55 sysv_abi=55'
    assert 'marker=42' in cases['original_changed']['stdout'] and 'marker=0' in cases['original_boundary']['stdout']
    assert all('synthetic_chain_result=42 restored_stack=1' in r['stdout'] for r in cases['chain_replays'])
    assert 'synthetic_chain_result=41' in cases['chain_changed']['stdout']
    assert 'machine_code_result=42 unmapped=1' in cases['rx']['stdout']
    for target in [abi, memory]:
        (build/(target.name+'.elf.txt')).write_text(invoke(['readelf', '-h', '-l', '-d', str(target)], env=env)['stdout'])
        (build/(target.name+'.disassembly.txt')).write_text(invoke(['objdump', '-d', str(target)], env=env)['stdout'])
    debugger = {'status': 'blocked', 'reason': 'Existing GDB not supplied; source/disassembly are not a live debugger run.'}
    if gdb:
        commands = ['set pagination off', 'set confirm off', 'set debuginfod enabled off', 'set disable-randomization off', 'break *ms_sum', 'run', 'info registers rcx rdx r8 r9 rsp rip', 'x/6gx $rsp', 'info sharedlibrary', 'continue']
        args = [gdb, '-nx', '-batch']
        for command in commands: args.extend(['-ex', command])
        trace = invoke([*args, str(abi)], expected=(0, 1), env=env)
        (build/'gdb-abi.txt').write_text(trace['stdout']+trace['stderr'])
        version = invoke([gdb, '--version'], env=env)['stdout'].splitlines()[0]
        if 'ptrace: Operation not permitted' in trace['stderr']:
            debugger = {'status': 'blocked', 'version': version, 'attempt': trace, 'trace': 'native/gdb-abi.txt', 'reason': 'Actual own-child GDB launch rejected by host ptrace restrictions. No live registers, mappings, breakpoint or fault trace observed.'}
        else:
            assert trace['exit_code'] == 0 and 'Breakpoint 1, ms_sum' in trace['stdout'] and 'ms_abi=55 sysv_abi=55' in trace['stdout']
            fault = invoke([gdb, '-nx', '-batch', '-ex', 'set debuginfod enabled off', '-ex', 'set disable-randomization off', '-ex', 'run nx', '-ex', 'info registers rip', '-ex', 'x/6bx $rip', '-ex', 'info proc mappings', str(memory)], env=env)
            assert 'SIGSEGV' in fault['stdout'] and '0xb8' in fault['stdout']
            (build/'gdb-nx.txt').write_text(fault['stdout']+fault['stderr'])
            debugger = {'status': 'passed', 'version': version, 'trace': 'native/gdb-abi.txt', 'nx_fault_trace': 'native/gdb-nx.txt', 'scope': 'Actual own-child Linux GDB. ASLR remains enabled. MS ABI call is not a Windows process/token execution.'}
    pe = {'status': 'blocked', 'reason': 'Existing Windows-target Clang not supplied; native Windows validation remains unexecuted regardless.'}
    if clang:
        invoke([clang, '--target=x86_64-pc-windows-msvc', '-c', '-O0', '-fno-stack-protector', SOURCE/'pe_marker.c', '-o', build/'pe-marker.obj'], env=env)
        invoke(['ld', '-mi386pep', '--entry', 'teaching_entry', '--subsystem', 'console', '--dynamicbase', '--nxcompat', '-o', build/'pe-marker.exe', build/'pe-marker.obj'], env=env)
        data = (build/'pe-marker.exe').read_bytes(); header = pe_header(data)
        header['entry_file_offset'] = rva_to_offset(header, header['entry_rva'])
        assert header['dynamic_base_flag'] and header['nx_compat_flag']
        for changed in [data[:60], data[:256]]:
            try: pe_header(changed)
            except ValueError: pass
            else: raise AssertionError('Truncated PE accepted.')
        try: rva_to_offset(header, 0xdead0000)
        except ValueError: pass
        else: raise AssertionError('Unmapped RVA accepted.')
        (build/'pe-marker.headers.txt').write_text(invoke(['objdump', '-x', build/'pe-marker.exe'], env=env)['stdout'])
        (build/'pe-marker.disassembly.txt').write_text(invoke(['objdump', '-d', build/'pe-marker.exe'], env=env)['stdout'])
        pe = {'status': 'passed', 'compiler': invoke([clang, '--version'], env=env)['stdout'].splitlines()[0], 'linker': invoke(['ld', '--version'], env=env)['stdout'].splitlines()[0], 'header': header, 'sha256': digest(build/'pe-marker.exe'), 'scope': 'Actual COFF/PE compilation and static parsing. No SDK imports, native loading, WinDbg, mitigation enforcement or Windows reliability result.'}
    return {'status': 'passed', 'compiler': invoke([compiler, '--version'], env=env)['stdout'].splitlines()[0], 'flags': flags, 'build_hashes': {t.name: digest(t) for t in [abi, memory]}, 'cases': cases, 'debugger': debugger, 'pe': pe, 'limits': 'Logical field overwrite remains inside the complete C object. Synthetic ROP intentionally pivots a supplied stack to own gadgets; no arbitrary memory exploit, address discovery, ASLR/canary/CET/CFG bypass or Windows execution. RW to RX request may be denied on another policy.'}


def managed_case(output, mono=None, mcs=None, env=None):
    if not (mono and mcs):
        return {'status': 'blocked', 'reason': 'Existing managed runtime/compiler not supplied. Windows API branch unexecuted.'}
    destination = output/'ManagedMarker.exe'
    invoke([mono, mcs, '-nologo', '-out:'+str(destination), SOURCE/'ManagedMarker.cs'], env=env)
    good = invoke([mono, destination, 'TEACH-42'], env=env)
    bad = invoke([mono, destination, 'changed'], expected=(2,), env=env)
    assert 'marker=42' in good['stdout'] and 'win32_api=unexecuted-on-this-platform' in good['stdout']
    return {'status': 'passed', 'runtime': invoke([mono, '--version'], env=env)['stdout'].splitlines()[0], 'compiler': invoke([mono, mcs, '--version'], env=env)['stdout'].strip(), 'assembly_sha256': digest(destination), 'accepted': good, 'rejected': bad, 'scope': 'Actual Mono managed execution on Linux; no Windows API, AppLocker, Office, PowerShell, AMSI or endpoint enforcement executed.'}


def normalize(value, output):
    if isinstance(value, str):
        return value.replace(str(output), '<run>').replace(str(SOURCE), '<source>')
    if isinstance(value, list): return [normalize(v, output) for v in value]
    if isinstance(value, dict): return {k: normalize(v, output) for k, v in value.items()}
    return value


def run(output, *, compiler='gcc', gdb=None, clang=None, mono=None, mcs=None, env=None):
    output = Path(output).resolve()
    if output.exists(): raise ValueError('Use a new output folder; never replace an earlier run.')
    if platform.system() != 'Linux' or platform.machine() != 'x86_64' or sys.byteorder != 'little':
        raise ValueError('Recorded native fixtures require Linux x86-64 little-endian; use another explicitly validated driver.')
    output.mkdir(parents=True)
    sources = {p.name: digest(p) for p in sorted(SOURCE.iterdir()) if p.is_file() and p.suffix in ['.py', '.c', '.S', '.cs', '.ps1', '.bas']}
    record = {'schema_version': 1, 'status': 'passed', 'checked_at': datetime.now(timezone.utc).isoformat(timespec='seconds'),
              'environment': {'system': platform.system(), 'machine': platform.machine(), 'libc': platform.libc_ver(), 'python': platform.python_version(), 'effective_uid': os.geteuid(), 'effective_gid': os.getegid(), 'capability_status': [line for line in Path('/proc/self/status').read_text().splitlines() if line.startswith(('Cap', 'NoNewPrivs', 'Seccomp'))]},
              'source_files': sources, 'native': native_case(output, compiler=compiler, gdb=gdb, clang=clang, env=env),
              'crypto': crypto_lab.run(output/'crypto'), 'channel': loopback_lab.channel_case(), 'enterprise': loopback_lab.enterprise_case(),
              'metadata': metadata_lab.run(output/'documents'), 'policy': policy_lab.run(), 'managed': managed_case(output, mono=mono, mcs=mcs, env=env),
              'unexecuted': {'native_windows': 'Windows kernel, WinDbg/MSVC build, native PE loader, SEH and protection/ROP retests unexecuted.', 'client_policy': 'Windows AppLocker/App Control, PowerShell, Office origin/trust, token and detection-layer retests unexecuted. Offline path-rule model is separate.', 'framework': 'No real Metasploit/C2 framework run, proxy/egress/TLS or production detection stack.', 'learner': 'No independent timed, immediate/delayed learner or physical paper-only lookup trial.'},
              'cleanup': 'All finite owned children exited, loopback listeners/server threads closed; successful anonymous RX mapping unmapped. Faulted NX child mapping reclaimed at process exit. No services, policies or global installation changed.'}
    record = normalize(record, output)
    # Normalize only absolute working paths in text; build/input bytes and hashes stay exact.
    for path in (output/'native').glob('*.txt'):
        path.write_text(normalize(path.read_text(), output))
    (output/'b410-run.json').write_text(json.dumps(record, indent=2)+'\n')
    return record


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    for name in ['compiler', 'gdb', 'clang', 'mono', 'mcs']:
        parser.add_argument('--'+name, default='gcc' if name == 'compiler' else None)
    args = vars(parser.parse_args())
    try:
        result = run(**args)
        print(json.dumps({'status': result['status'], 'checked_at': result['checked_at'], 'source_count': len(result['source_files']), 'gdb': result['native']['debugger']['status'], 'pe_static': result['native']['pe']['status'], 'managed_linux': result['managed']['status'], 'oracle_queries': [c['oracle_queries'] for c in result['crypto']['padding_oracles']], 'channel_completions': result['channel']['unique_completions'], 'unexecuted': result['unexecuted']}, indent=2))
        return 0
    except (OSError, ValueError, RuntimeError, AssertionError, subprocess.TimeoutExpired) as failure:
        print(json.dumps({'status': 'inconclusive', 'reason': str(failure)})); return 2


if __name__ == '__main__': raise SystemExit(main())
