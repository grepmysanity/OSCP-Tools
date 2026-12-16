# B01–B03 runnable companions

Original lab code, synthetic captures/byte inputs and teaching cases: CC0-1.0.
No third-party tool executable or installer is shipped. Python 3.10+ on Linux,
GCC, libacl, owned scratch files and loopback TCP are the core prerequisites.
Generated PCAPs contain documentation addresses; no packet is sent externally.

Run from this folder into a NEW output destination:

```bash
python3 run_lab.py --output my-core-run
```

This executes packet, actual Linux ACL/restore, offline Windows model and local
state-service controls. Optional engines remain Blocked if not supplied. A core
pass does not mean all engines ran. Obtain tools using their maintainer/package
instructions; don't modify global host configuration for this exercise.

With existing local installations, opt into engines:

```bash
python3 run_lab.py --output my-engine-run --snort /path/to/snort --zeek /path/to/zeek --afl-dir /path/to/afl/bin --afl-cc /path/to/afl/bin/afl-clang-fast --boofuzz-python /path/to/venv/bin/python
```

The Snort configuration is checked for 2.9, not 3. Zeek 8.0.10, Snort 2.9.20,
AFL++ 4.09c with Clang 17.0.6 and boofuzz 0.4.2 ran in the recorded Linux lab.
Use --daq-dir for a private Snort DAQ path. Private extracted tools may require
--library-path, --afl-path, --clang and --zeek-prefix (includes builtin scripts).
Do not assume a different release or architecture produces identical results.
Recorded acquisition hashes and verification limits are in acquisition.json.

The AFL runner builds temporary LLVM/persistent and plain replay variants,
fuzzes each for six seconds, reduces an assertion input, runs three fresh
same-assertion replays and fixed/boundary/malformed controls, then executes
afl-cmin and remeasures the same fixed-build bitmap union. Missing tools, no
finding or inconsistent controls are inconclusive, not proof of a safe target.
Counts are stochastic. Stability below 100% remains a diagnosis limitation.
The volatile result sink preserves parser decisions under optimization; it
does not affect the next input. The oracle is an assertion, not memory damage.

The boofuzz runner sends 24 typed-frame cases per build through HELLO -> ARM
TEACH -> DATA to its own 127.0.0.1 ephemeral listener. FAULT is an intentional
semantic response, not a crash. Fixed capacity rejection and fresh full-prefix
replays are checked. No arbitrary host or port is accepted by these drivers.

Actual Linux syscalls restore the original owned ACL and unchanged content and
remove temporary folders/listeners. The record distinguishes UID 0 from the
observed zero capability mask. Only UID/GID 0 is mapped here, so named other-user
ACL behavior remains a model and unmapped-ID setup failure is recorded.
Do not infer system MAC enforcement from a context string.

On a separate Windows teaching host (UNEXECUTED here):

```powershell
.\host-windows.ps1 -OutputDirectory .\my-windows-run
```

Option -SecurityEvents requires actual query rights/audit visibility. The script
changes only its own temporary file DACL, retests and restores it; host queries
are read-only. It captures native token evidence. Generated XML and the limited
hex-ACE/MIC model are not Windows access checks. Broader/restricted/conditional
descriptors are inconclusive; the parser intentionally supports a narrow subset.

Read actual Zeek-derived query exercises without a cluster:

```bash
python3 elastic_lab.py --documents recorded/elastic-documents.json
```

That is a Python MODEL, not Elasticsearch. On an already running, authorized
local cluster (UNEXECUTED here), --endpoint accepts only a literal loopback
origin. --ca selects its trusted CA; --ask-api-key reads a key without saving it
and requires HTTPS. A fresh teaching index is created, mapped, bulk-refreshed,
queried with exact/shard controls and deleted; an existing index is never used.
Cluster credentials/index privileges and a supported ordinary service user
are prerequisites. Do not disable authentication/TLS or run Elasticsearch as
root to match this example. Preserve/report cleanup failure explicitly.

recorded/ retains the reviewed engine run, generated captures, normalized docs,
original rules, Windows fixture, corpus and finding bytes. Paths/terminal color
were normalized in text only; hashes/bytes are retained and the private original
record was preserved. Times and Zeek UIDs may change on a fresh replay.
Manifests bind sources and inputs. No full course, exam allowance, stable complete
coverage, exploitation, protected execution, production sensor operation or
independent learner result is established. Raw capture, live Windows/Elastic,
binary-only QEMU/FRIDA and independent/delayed practice remain pending.

The runner never installs dependencies. Its inherited child-process limits and
temporary resources do not make it a security sandbox. Preserve each output
folder and source/input context before removing only your generated artifacts.
