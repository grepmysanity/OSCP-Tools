# Bounded executable research lab

Original teaching scripts, C parser and generated inputs: CC0-1.0. The pack
contains sources and byte inputs; compile locally. No executable is shipped.
Python 3.10+, Linux/POSIX, GCC with AddressSanitizer, matching gcov and readelf
are required. objdump adds the optional static function listing.

From this folder, use a new output destination:

```bash
python3 run_lab.py --output my-research-run
```

The driver records installed versions and source/binary/input hashes, builds
three local variants, runs controls and 28 deterministic grammar cases,
reduces a same-fault input, replays it in three fresh processes, retests the
fixed build, measures fixed-build source-line/branch coverage and distills a
corpus while preserving that measured union. Compiler outputs are temporary
and removed after the run. Existing output folders are refused. The tool does
not install dependencies or use the network.

For one replay, compile the trusted source:

```bash
gcc -std=c11 -Wall -Wextra -Werror -O0 -g -fno-omit-frame-pointer -fstack-protector-strong -Wl,-z,relro,-z,now -fno-pie -no-pie -fsanitize=address protocol.c -o target-asan
ASAN_OPTIONS=detect_leaks=0:halt_on_error=1:exitcode=86:symbolize=1 python3 bounded_io.py --target ./target-asan --input inputs/benign.bin
ASAN_OPTIONS=detect_leaks=0:halt_on_error=1:exitcode=86:symbolize=1 python3 bounded_io.py --target ./target-asan --input inputs/long.bin
```

The launcher preserves input bytes, uses an argument list without a shell,
caps combined captured output at 65536 bytes and applies a 1-second monotonic
deadline. Its exit 0 means completed collection, including child rejection or
ASan failure; inspect JSON status, child exit and diagnostics. Exit 2 means
collection/input failure or a budget limit. This launcher is not a sandbox.
The vulnerable parser has a deliberate destination-bound bug. Keep its local
teaching scope. `-DFIXED` adds the check; protocol rejection is not a crash.

`inputs/` contains six preserved teaching byte files. `recorded/` contains the
actual checked run; addresses, timing and binary hashes may differ after a new
build. Source/output filenames in recorded text use portable `<build>` labels;
hex fields retain captured bytes. Tool features and per-exam status are separate
in `tool-records.json`. No exam allowance, exploitation, instruction-pointer
control or mitigation bypass is established. AFL++, boofuzz, GDB and WinDbg
were not executed. This generator measures coverage after generation; it is
not a coverage-guided fuzzer or a remote stateful protocol test.

If a tool is absent, preserve that failure and read the source/recorded evidence.
That is assisted analysis, not successful local reproduction. To clean up a
manual replay, remove only your generated target in this folder after retaining
the input/source/output evidence. No system configuration is changed.
