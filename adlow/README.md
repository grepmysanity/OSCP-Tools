# adlow / adhigh — Active Directory from Kali, in the right order, every step verified

Both run on Kali against explicitly assigned hosts, print each command exactly as run, save each step's raw output in a private directory, and check expected artifacts
(an empty roast file or a rejected credential is reported, never silently skipped), and end in a
**TOP LEADS** block with the exact next command for each finding. It is built to catch the common AD misses:
a wrong Kerberos realm, roasting that never ran, AD CS never checked, and a credential-reuse path proposed but never
verified.

**Exam default: work the [AD methodology checklist](../notes-site/field-ad-methodology.html) manually.** These helpers can issue broad checks; `adlow` uses DC-only BloodHound collection by default; `-C assigned-computers.txt` enables `All` with an explicit FQDN allowlist. `adhigh` also checks assigned-host shares, local groups, sessions, logged-on users, WinRM and RDP authentication, plus domain inventory when using domain credentials. Both helpers run read-only credential checks on the assigned DC when given a domain account; neither reuses recovered credentials, executes remotely or dumps credential stores. Review exact targets/actions before using either on exam scope.

**Prefer to run it by hand, or need to understand or verify a step?** Every step in these scripts is written
out as the individual commands, gate-ordered and each with its verification check, in
[`MANUAL.md`](field-ad-manual.html) — the by-hand mirror and the do-not-skip checklist. From a Windows
foothold instead of Kali, the same gates with native / PowerView / Rubeus commands are in
[`WINDOWS.md`](field-ad-windows.html).

| Script | Privilege | What it does |
|---|---|---|
| `adlow` | none, or one domain user | preflight, anonymous and authenticated enumeration, roasting checks, directory and AD CS leads, BloodHound collection, SMB validation on assigned hosts and LDAP validation on the DC. `--spray` refuses. |
| `adhigh` | a credential with a suspected admin right | SMB admin map; read-only shares, local groups, sessions and logged-on users; WinRM/RDP authentication; domain users, groups, password policy and delegation when using a domain account. Reads accessible LAPS/gMSA/GPP credentials on the assigned DC; no credential reuse, remote execution or NTDS collection. |

## Run

Start with the [AD methodology checklist](field-ad-methodology.html), then use the [AD field card](field-ad-field-card.html) for quick tool choices and error decoding.


```bash
adlow  -d corp.local -D 10.0.0.10                                   # nothing known yet
adlow  -d corp.local -D 10.0.0.10 -u jdoe -p 'Pass1' -t hosts.txt   # one domain user
adlow  -d corp.local -D 10.0.0.10 -u jdoe -H <nthash> -t hosts.txt  # pass the hash
adhigh -d corp.local -D 10.0.0.10 -u j.admin -p 'Pass1' -t hosts.txt  # read-only high-privilege inventory
```

`hosts.txt` is one IP per line (the DC is always added). `-C assigned-computers.txt` enables BloodHound `All` only for explicitly assigned computer FQDNs; without it, the helper uses `DCOnly`. `-U users.txt` feeds known names to kerbrute and AS-REP
(AutoRecon writes `_all_users.txt` and each target's `_harvest_usernames.txt`). `--report /path/report.html` writes a private HTML report that opens by clicking it in a file manager. The report includes leads and step output and is created with mode 0600; choose a new path each run. `--dry-run` prints the commands and runs nothing. `--spray` is refused by `adlow`; any guess belongs in a deliberate manual workflow after policy and attempt-history review.
Output goes to `~/exam/evidence/<profile>/ad{low,high}-<time>/` with `TOP-LEADS.md`, `commands.log` and one file per step. Commands are logged verbatim, supplied credentials included, because an exam report has to show the exact command that produced each result and a masked line cannot be reproduced. The outputs therefore contain passwords and hashes in clear: the directory is mode 700 and the HTML report 0600, and that is the only thing protecting them. Treat both as credential material, and read the report before sending it anywhere other than your own submission. `adhigh` also saves readable LAPS, gMSA and GPP results for domain accounts; it does not retest recovered secrets. A nonzero command now appears in the failure list; an empty output still requires context before interpreting it.

## Rules baked in

- The domain must be the DNS name with a dot; a mismatch with the DC's own banner is a CRITICAL lead, because
  Kerberos tools fail silently with the wrong realm.
- `adlow --spray` refuses. Review policy, attempt history and account scope before one manual credential guess.
- `adlow` enumerates directory, shares, roasting and BloodHound leads. With a domain account, it checks readable LAPS credentials for computer names observed on assigned IPs or listed with `-C`, and gMSA/GPP credentials via the assigned DC. `adhigh` limits LAPS checks to computer names observed on assigned IPs, and checks assigned-host rights without executing commands.
- Associate each recovered secret with its actual account and local/domain scope before a manual, scoped follow-up. The scripts never reuse credentials. Credential-read results, and the logged commands themselves, contain plaintext passwords or hashes: protect both the evidence directory and the HTML report, and read either one before sharing it outside your own submission.

## Reading the output

- `[!!!]` red: inspect promptly (roast hashes, possible template issue or admin lead); independently verify the next capability.
- `[ + ]` yellow: check next (readable share, delegation, trusts, logged-on users).
- `[ ! ]` steps that produced nothing: not proof of absence — the realm, clock or credential may be wrong.
- No leads after completed collection means revisit query scope, known objects, credentials and independent evidence. Do not infer an escalation path from an empty query.
- At startup `adlow` prints a `[ + ]` note for any missing enrichment tool (`kerbrute`, `certipy-ad`,
  `bloodhound-ce-python`, `ntpdate`) with the install command, so a whole attack class is never skipped
  silently — roasting or certipy that "never ran" is usually a tool that is not installed.

## OSCP compliance

OffSec support (5 November 2026) confirmed students may create or use custom or AI-built tools if they break
no exam restriction, and that automatic *enumeration* is allowed. Review the current exam restrictions and the exact command before execution:

- **`adlow` enumerates and validates; `adhigh` inventories assigned-host rights and access.** Accessible directory/GPP credential reads are automated for domain accounts; host credential-store dumping is not. No spoofing, poisoning or relay is intended; inspect each selected module against current exam restrictions.
- **No exploit modules.** `adlow` no longer invokes NetExec `pre2k`, which tries guessed computer-account logons. `adhigh` uses only read-only directory and SYSVOL credential modules.
- **Roasting and RID cycling** are standard enumeration; kerbrute runs with `--safe`.
- **No automated spraying or recovered-secret sweep.** `adlow --spray` is refused, and `adhigh` does not try a secret as another account.
- **Shell/proof and NTDS are manual.** Neither helper runs them. Verify the actual objective and replication rights before an NTDS/DCSync request.
- **NetExec caveat:** `nxc` is NetExec. OffSec's FAQ names CrackMapExec, and the allowed list is "not limited to"
  the named tools, so assess each NetExec feature by its actual behavior and current rules. Do not assume all flags are interchangeable with `crackmapexec`; check the installed tool help.
- Re-read the current Exam Guide on exam week; a tool name is never an approval.

## Report citation

`adlow`, `adhigh` and `adcommon.sh` are pre-cited in the SysReptor template (purpose, full source, SHA-256). After changing one of
them, run `sysreptor-push template` so new projects cite the current code; delete their entries before export if you did not run them.

## Caveats

Updated 7 December 2026. The enumeration-only helper behavior passed synthetic CLI tests. No live lab domain was reachable, so end-to-end efficacy remains unverified. Flags were taken
from the installed NetExec 1.5.1, Impacket 0.13, Certipy 5.1, kerbrute 1.0.3 and bloodhound-ce-python; the
first live run should be against a practice domain, reading `commands.log` alongside.

Trust and DNS-record enumeration use version-stable core features (`--query`, the `get-network`
module) rather than the NetExec modules `enum_trusts` / `ldap-checker` / `enum_dns`,
which were removed or renamed in NetExec 1.5.x. If a step still returns nothing on a known-good target,
confirm the module or flag against `nxc ldap -L` / `nxc ldap --help` for the version you are running.

## Install

```bash
./install.sh            # symlinks adlow, adhigh, hostgen into ~/.local/bin and lists missing tools
```

Keep the files together: `adlow`/`adhigh` source `adcommon.sh` from their own directory. Needs Kali (or any Linux with
`nxc`, `kerbrute`, `certipy-ad`, `bloodhound-ce-python`, impacket, `ldapsearch`, `ntpdate`). Output defaults to
`~/exam/evidence/<profile>/`; override with `-o DIR`. Use only against hosts you are authorised to test.
