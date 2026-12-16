# Original B11–B16 owned teaching lab

CC0 original Python/C/SQL sources and original generated public teaching data.
Use only new owned output folders. The finite runner installs no tools and makes
no host-wide service, policy or configuration changes; no external target is used.
Do not use the fixed public fixture keys/passwords/certificates as credentials.

Core: Linux, Python 3.12-compatible, cryptography 46-compatible API, GCC, OpenSSH
with SSHSIG support, owned child/file execution and loopback TCP. Actual versions,
capabilities, outcomes and limits are in tool-records.json and recorded/b1116-run.json.

    python3 run_lab.py --output my-run

MIT and Ansible are optional existing-runtime inputs, never installed by the driver:

    python3 run_lab.py --output my-native-run --native-prefix /path/to/mit-prefix --ansible-prefix /path/to/ansible-prefix

A private MIT prefix needs KDC/database/client/admin binaries, DB2 plugin and
matching libraries. Debian alternative clients with .mit suffix are supported.
Ansible needs core/Jinja2/MarkupSafe/resolvelib and its Python dependencies.
The reviewed tools were privately extracted from individually SHA256/size-verified
packages in a signed Ubuntu snapshot. No vendor executables/packages are bundled.

Recorded native Kerberos/Ansible results are actual, not a replay promise on an
unprovisioned machine. Missing optional runtimes remain unexecuted. The reviewed
ssh-agent request failed with Unix-socket EPERM; actual direct-file SSH signature
controls remain separate. No agent forwarding/server login is claimed.

The runner owns its generated realm database/keytabs/stash and removes the named
cache/stops the KDC. These ephemeral realm files are not copied into this public
pack; their reviewed hashes/outputs remain in the run record. All supplied keys,
certificates, assertions, database rows, identities and messages are original
teaching fixtures, with no real account/session/organization data.

Actual: own shared-library marker/hash control; local Ansible copy/check/repeat;
MIT keytab/TGT/service-ticket/key rotation; public AEAD key dependency; actual
loopback mutual TLS and application entitlement; original signed assertions,
SQLite current authorization/session revocation; signed/encrypted SQLite backup,
local outage and restore through business read; journal/hash/anchor controls,
owned configuration rollback; harmless source-copy release gate and child tests.

Generated models: governance authority/arithmetic, SQL/directory hop capability,
simple confidentiality/integrity lattice, incident approval/time facts, metrics
and closure eligibility. Model reviewer fields are not actual human reviewers.
Recovery RPO uses generated logical times; recovery elapsed milliseconds measure
only this tiny local app, including its interruption through first business read.
Deletion is an application row operation, not verified media/key/backup erasure.

UNEXECUTED: SQL Server/SQLCLR/linked servers/AD delegation/trust/forest/kiosk,
native provisioning/IdP/OIDC/SAML/logout/refresh propagation, remote Ansible or
Artifactory API, production PKI/revocation/cloud/facility/recovery, independent
custody/signing authority/human audit and organizational effectiveness, current
real browsers/devices/physical paper and independent/delayed learner trials.
sql_context.sql is an explicitly unexecuted read-only owned-platform collector.

Retain earlier inputs/records and cleanup failures. All finite server/agent/KDC
children exit, sockets close, threads join and database connections close; only
owned new evidence folders remain. Do not repoint profiles at a real realm or
use real data/credentials. No global policy weakening is part of this exercise.
