/* OSCP report builder — offline, deterministic, no network, no AI.
   Structures and checks the operator's own input; it never generates findings.
   State persists via OSCPStore when present, else localStorage, else memory. */
(() => {
  'use strict';
  const KEY = 'oscp-report-v1';
  const store = window.OSCPStore || null;
  const $ = (id) => document.getElementById(id);
  const esc = (s) => String(s == null ? '' : s).replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
  const uid = () => 'm' + Date.now().toString(36) + Math.random().toString(36).slice(2, 6);

  const memFallback = { v: null };
  function load() {
    try {
      if (store && typeof store.json === 'function') return store.json(KEY, null, valid) || fresh();
      const raw = localStorage.getItem(KEY);
      if (raw) { const o = JSON.parse(raw); if (valid(o)) return o; }
    } catch (e) { /* fall through */ }
    return memFallback.v || fresh();
  }
  function save() {
    memFallback.v = state;
    try {
      if (store && typeof store.set === 'function') { store.set(KEY, JSON.stringify(state)); return; }
      localStorage.setItem(KEY, JSON.stringify(state));
    } catch (e) { /* memory-only; export reminder stands */ }
  }
  function valid(o) { return o && typeof o === 'object' && Array.isArray(o.machines) && o.exam && typeof o.exam === 'object'; }
  function fresh() { return { exam: { osid: '', type: 'OSCP+', date: '' }, machines: [], log: [] }; }

  let state = load();

  const PHASES = { enum: 'Enumeration', foothold: 'Initial access', privesc: 'Privilege escalation', lateral: 'Lateral movement', proof: 'Proof / evidence', cleanup: 'Cleanup' };

  function machine(type) {
    return {
      id: uid(), name: '', ip: '', type: type || 'standalone',
      route: '', creds: '',
      svc: '', vuln: '', fcmd: '', fsrc: '', fevi: '',
      pprereq: '', pcmd: '', ptrig: '', pevi: '',
      localPath: '', localShot: '', localSub: false,
      rootPath: '', rootShot: '', rootSub: false,
      interactive: false, ipInShot: false,
      cleanup: ''
    };
  }

  /* Copy name/IP/credentials of the tracker's scored exam slots; never overwrite existing cards. */
  function importTracker() {
    const board = store && typeof store.json === 'function' ? store.json('oscp-tracker-v1', null, (o) => o && Array.isArray(o.rows)) : null;
    if (!board) { alert('No tracker board found in this browser. Fill in the Tracker page first.'); return; }
    const key = (v) => String(v || '').trim().toLowerCase();
    // Mirror the tracker's duplicate rule: AD hosts are remembered first, then a
    // standalone reusing an AD/earlier host's IP or name is a duplicate (unscored there).
    const seen = new Set(), dupe = new Set();
    const remember = (r) => { if (key(r.ip)) seen.add(key(r.ip)); if (key(r.name)) seen.add(key(r.name)); };
    board.rows.filter((r) => /^ad-[123]$/.test(r.slot || '')).forEach(remember);
    board.rows.filter((r) => /^standalone-[123]$/.test(r.slot || '')).forEach((r) => {
      if ((key(r.ip) && seen.has(key(r.ip))) || (key(r.name) && seen.has(key(r.name)))) dupe.add(r);
      else remember(r);
    });
    const have = new Set(state.machines.flatMap((m) => [key(m.ip), key(m.name)]).filter(Boolean));
    const named = board.rows.filter((r) => /^(ad|standalone)-[123]$/.test(r.slot || '') && (key(r.ip) || key(r.name)));
    const rows = named.filter((r) => !dupe.has(r));
    const fresh = rows.filter((r) => !(have.has(key(r.ip)) || have.has(key(r.name))));
    if (!fresh.length) { alert(named.length ? 'Every tracker host is already in the report (or flagged as a duplicate).' : 'The tracker has no named exam hosts yet.'); return; }
    const notes = [];
    if (rows.length > fresh.length) notes.push((rows.length - fresh.length) + ' already present');
    if (named.length - rows.length) notes.push((named.length - rows.length) + ' duplicate row(s) skipped');
    if (!confirm('Add ' + fresh.length + ' machine card(s) from the tracker' + (notes.length ? ' (' + notes.join(', ') + ')' : '') + '?')) return;
    fresh.forEach((r) => {
      const m = machine(r.slot.startsWith('ad-') ? 'ad' : 'standalone');
      m.name = String(r.name || ''); m.ip = String(r.ip || ''); m.creds = String(r.creds || '');
      // Carry the tracker's F/S/C progress that maps cleanly onto a builder card.
      if (r.localSubmit) m.localSub = true;
      if (r.proofSubmit) m.rootSub = true;
      if (r.localShot && r.proofShot) m.ipInShot = true;
      state.machines.push(m);
    });
    save(); renderAll();
  }

  /* ---------- render: exam meta ---------- */
  function renderMeta() {
    const g = $('rb-exam-meta');
    const f = [
      ['osid', 'OSID (OS-XXXXX)', 'text', state.exam.osid],
      ['type', 'Exam', 'select', state.exam.type],
      ['date', 'Exam date', 'date', state.exam.date]
    ];
    g.innerHTML = f.map(([k, lbl, t, v]) => {
      if (t === 'select') return `<div class="rb-field"><label for="rb-exam-${k}">${lbl}</label><select id="rb-exam-${k}" data-exam="${k}"><option${v === 'OSCP+' ? ' selected' : ''}>OSCP+</option><option${v === 'OSCP' ? ' selected' : ''}>OSCP</option></select></div>`;
      return `<div class="rb-field"><label for="rb-exam-${k}">${lbl}</label><input id="rb-exam-${k}" data-exam="${k}" type="${t}" value="${esc(v)}"></div>`;
    }).join('');
    g.querySelectorAll('[data-exam]').forEach((el) => el.addEventListener('input', () => { state.exam[el.dataset.exam] = el.value; save(); schedulePreview(); }));
  }

  /* ---------- render: machines ---------- */
  const FIELDS = [
    ['Initial access', [
      ['svc', 'Service &amp; version', 'in', 'e.g. Apache 2.4.49 / SMB / MSSQL 2019'],
      ['vuln', 'Vulnerability (+ CVE)', 'in', 'e.g. path traversal, CVE-2021-41773'],
      ['fcmd', 'Exact commands / request', 'ta', 'the commands you ran, verbatim'],
      ['fsrc', 'Payload / exploit source', 'in', 'URL of the PoC, or msfvenom line; note any edits'],
      ['fevi', 'Evidence of success', 'ta', 'the shell prompt, whoami/id output, response']
    ]],
    ['Privilege escalation', [
      ['pprereq', 'Prerequisite found', 'in', 'the sudo rule / writable service / token / kernel'],
      ['pcmd', 'Exact commands', 'ta', 'commands run to escalate'],
      ['ptrig', 'Trigger', 'in', 'how the escalation fired'],
      ['pevi', 'Evidence of success', 'ta', 'new identity: whoami → root / SYSTEM']
    ]]
  ];

  function renderMachines() {
    const wrap = $('rb-machines');
    if (!state.machines.length) { wrap.innerHTML = '<p class="rb-muted">No machines yet. Add a standalone or an AD host above.</p>'; return; }
    wrap.innerHTML = state.machines.map((m, i) => machineCard(m, i)).join('');
    state.machines.forEach((m) => renderCardChecks(m));
    wrap.querySelectorAll('[data-mid]').forEach((el) => {
      const h = () => { const m = state.machines.find((x) => x.id === el.dataset.mid); if (!m) return; m[el.dataset.k] = el.type === 'checkbox' ? el.checked : el.value; save(); if (el.dataset.k === 'name' || el.dataset.k === 'ip') { renderLogHosts(); } renderCardChecks(m); schedulePreview(); scheduleValidate(); };
      el.addEventListener(el.type === 'checkbox' ? 'change' : 'input', h);
    });
    wrap.querySelectorAll('[data-del]').forEach((b) => b.addEventListener('click', () => { if (!confirm('Remove this machine and its fields?')) return; state.machines = state.machines.filter((x) => x.id !== b.dataset.del); save(); renderAll(); }));
    wrap.querySelectorAll('[data-up]').forEach((b) => b.addEventListener('click', () => move(b.dataset.up, -1)));
    wrap.querySelectorAll('[data-down]').forEach((b) => b.addEventListener('click', () => move(b.dataset.down, 1)));
  }
  function move(id, d) { const i = state.machines.findIndex((x) => x.id === id); const j = i + d; if (i < 0 || j < 0 || j >= state.machines.length) return; const a = state.machines; [a[i], a[j]] = [a[j], a[i]]; save(); renderAll(); }

  function fieldInput(m, k, lbl, kind, ph) {
    const v = m[k] || '';
    if (kind === 'ta') return `<div class="rb-field"><label>${lbl}</label><textarea data-mid="${m.id}" data-k="${k}" placeholder="${esc(ph)}">${esc(v)}</textarea></div>`;
    return `<div class="rb-field"><label>${lbl}</label><input data-mid="${m.id}" data-k="${k}" type="text" value="${esc(v)}" placeholder="${esc(ph)}"></div>`;
  }
  function machineCard(m, i) {
    const title = (m.name || 'Unnamed') + (m.ip ? ' · ' + m.ip : '') + ' · ' + (m.type === 'ad' ? 'AD host' : 'standalone');
    const groups = FIELDS.map(([g, fs]) => `<h3>${g}</h3><div class="rb-grid">${fs.map(([k, lbl, kind, ph]) => fieldInput(m, k, lbl, kind, ph)).join('')}</div>`).join('');
    return `<details class="rb-machine" open>
<summary>${esc(title)}</summary>
<div class="rb-cardchecks" data-checks="${m.id}" aria-label="What this host still needs to score"></div>
<div class="rb-grid">
  <div class="rb-field"><label>Machine name</label><input data-mid="${m.id}" data-k="name" type="text" value="${esc(m.name)}" placeholder="e.g. WEB01"></div>
  <div class="rb-field"><label>IP</label><input data-mid="${m.id}" data-k="ip" type="text" value="${esc(m.ip)}" placeholder="10.x.x.x"></div>
  <div class="rb-field"><label>Type</label><select data-mid="${m.id}" data-k="type"><option value="standalone"${m.type === 'standalone' ? ' selected' : ''}>Standalone (10+10)</option><option value="ad"${m.type === 'ad' ? ' selected' : ''}>AD set host</option></select></div>
</div>
<div class="rb-field" style="margin-top:.5rem"><label>How you reached this host (access route / pivot)</label><input data-mid="${m.id}" data-k="route" type="text" value="${esc(m.route)}" placeholder="direct from Kali · tunnel via WEB01 (Ligolo) · pass-the-hash as svc_sql from SRV01"></div>
${groups}
<h3>Credentials recovered here</h3>
<div class="rb-field"><label>Credentials / hashes / keys obtained on this host — and where each came from</label><textarea data-mid="${m.id}" data-k="creds" placeholder="user:hash (SAM via secretsdump), plaintext from config /var/www/app.conf, svc_sql password from LSASS — note the SOURCE so reuse on the next host is reproducible">${esc(m.creds)}</textarea></div>
<h3>Proof</h3>
<div class="rb-grid">
  <div class="rb-field"><label>local.txt path</label><input data-mid="${m.id}" data-k="localPath" type="text" value="${esc(m.localPath)}" placeholder="/home/user/local.txt or C:\\Users\\..\\Desktop\\local.txt"></div>
  <div class="rb-field"><label>local.txt screenshot filename</label><input data-mid="${m.id}" data-k="localShot" type="text" value="${esc(m.localShot)}" placeholder="e.g. web01-local.png"></div>
  <div class="rb-field"><label>proof.txt path</label><input data-mid="${m.id}" data-k="rootPath" type="text" value="${esc(m.rootPath)}" placeholder="/root/proof.txt or C:\\Users\\Administrator\\Desktop\\proof.txt"></div>
  <div class="rb-field"><label>proof.txt screenshot filename</label><input data-mid="${m.id}" data-k="rootShot" type="text" value="${esc(m.rootShot)}" placeholder="e.g. web01-proof.png"></div>
</div>
<label class="rb-chk"><input type="checkbox" data-mid="${m.id}" data-k="interactive"${m.interactive ? ' checked' : ''}> Proof read from an interactive shell (not a web shell or single command result)</label>
<label class="rb-chk"><input type="checkbox" data-mid="${m.id}" data-k="ipInShot"${m.ipInShot ? ' checked' : ''}> Target IP (ipconfig/ip addr) visible in the same screenshot as each flag</label>
<label class="rb-chk"><input type="checkbox" data-mid="${m.id}" data-k="localSub"${m.localSub ? ' checked' : ''}> local.txt value submitted in the control panel</label>
<label class="rb-chk"><input type="checkbox" data-mid="${m.id}" data-k="rootSub"${m.rootSub ? ' checked' : ''}> proof.txt value submitted in the control panel</label>
<div class="rb-field" style="margin-top:.5rem"><label>Cleanup / state changes to revert</label><textarea data-mid="${m.id}" data-k="cleanup" placeholder="files uploaded, accounts/ACLs changed, and how they were undone">${esc(m.cleanup)}</textarea></div>
<div class="rb-actions"><button class="btn" type="button" data-up="${m.id}">↑ Move up</button><button class="btn" type="button" data-down="${m.id}">↓ Move down</button><button class="btn" type="button" data-del="${m.id}">Remove machine</button></div>
</details>`;
  }

  /* ---------- live log ---------- */
  function renderLogHosts() {
    const sel = $('rb-log-host');
    const cur = sel.value;
    const opts = ['<option value="">(unassigned)</option>'].concat(state.machines.map((m) => `<option value="${m.id}">${esc(m.name || 'Unnamed')}${m.ip ? ' · ' + esc(m.ip) : ''}</option>`));
    sel.innerHTML = opts.join('');
    if (cur && state.machines.some((m) => m.id === cur)) sel.value = cur;
    else if (state.machines.length) sel.value = state.machines[state.machines.length - 1].id; // default to current machine so entries attach
  }
  function renderLog() {
    const list = $('rb-log-list');
    $('rb-log-count').textContent = state.log.length ? state.log.length + ' entr' + (state.log.length === 1 ? 'y' : 'ies') + ' logged' : '';
    if (!state.log.length) { list.innerHTML = '<p class="rb-muted">No entries yet. Logging each command as you run it is the habit that saves the report window.</p>'; return; }
    const name = (id) => { const m = state.machines.find((x) => x.id === id); return m ? (m.name || 'Unnamed') : '—'; };
    list.innerHTML = '<table class="rb-log-table"><thead><tr><th>Host</th><th>Phase</th><th>Command</th><th>Result</th><th>Note</th><th></th></tr></thead><tbody>' +
      state.log.map((e) => `<tr><td>${esc(name(e.host))}</td><td>${esc(PHASES[e.phase] || e.phase)}</td><td><code>${esc(e.cmd)}</code></td><td>${esc(e.res)}</td><td>${esc(e.note)}</td><td><button class="btn" type="button" data-logdel="${e.id}">✕</button></td></tr>`).join('') +
      '</tbody></table>';
    list.querySelectorAll('[data-logdel]').forEach((b) => b.addEventListener('click', () => { state.log = state.log.filter((e) => e.id !== b.dataset.logdel); save(); renderLog(); state.machines.forEach((m) => renderCardChecks(m)); schedulePreview(); scheduleValidate(); }));
  }
  function addLog() {
    const cmd = $('rb-log-cmd').value.trim();
    if (!cmd) { $('rb-log-cmd').focus(); return; }
    state.log.push({ id: uid(), host: $('rb-log-host').value, phase: $('rb-log-phase').value, cmd, res: $('rb-log-res').value.trim(), note: $('rb-log-note').value.trim(), ts: Date.now() });
    save();
    $('rb-log-cmd').value = ''; $('rb-log-res').value = ''; $('rb-log-note').value = '';
    renderLog(); state.machines.forEach((m) => renderCardChecks(m)); schedulePreview(); scheduleValidate(); $('rb-log-cmd').focus();
  }

  /* ---------- markdown ---------- */
  function logFor(id, phase) { return state.log.filter((e) => e.host === id && (!phase || e.phase === phase)); }
  // Pick a fence longer than any backtick run inside the code, so commands containing ``` do not break out.
  function fence(code) {
    const runs = (String(code).match(/`+/g) || []).map((r) => r.length);
    const bars = '`'.repeat(Math.max(3, (runs.length ? Math.max(...runs) : 0) + 1));
    return '\n' + bars + '\n' + code + '\n' + bars + '\n';
  }
  function mdBlock(entries) {
    if (!entries.length) return '';
    return fence(entries.map((e) => e.cmd + (e.res ? '\n# → ' + e.res.replace(/\n/g, '\n#   ') : '')).join('\n'));
  }
  // Reference a pasted screenshot; keep images in a screenshots/ folder next to the report source.
  function img(file, cap) {
    return file ? '\n\n![' + (cap || file) + '](screenshots/' + file + ')\n' : '';
  }
  function hostSection(m, idx) {
    const S = [], who = m.name || m.ip || 'target';
    S.push('### ' + idx + '. ' + (m.name || 'Unnamed') + ' (' + (m.ip || 'IP?') + ')');
    if (m.route) S.push('\n_Access route: ' + m.route + '_');
    const enumLog = logFor(m.id, 'enum');
    if (m.svc || enumLog.length) { S.push('\n#### Service Enumeration'); if (m.svc) S.push('\n' + m.svc); if (enumLog.length) S.push(mdBlock(enumLog)); }
    S.push('\n#### Initial Access' + (m.vuln ? ' — ' + m.vuln : ''));
    S.push('\n- **Vulnerability explanation:** ' + (m.vuln || '<name the flaw and why it is exploitable>'));
    S.push('- **Vulnerability fix:** <specific remediation — patch, version or configuration change>');
    S.push('- **Severity:** <Critical / High / Medium>');
    if (m.fsrc) S.push('- **Exploit / PoC source:** ' + m.fsrc + (/modif/i.test(m.fsrc) ? ' _(modified — see Additional Items)_' : ''));
    S.push('\n**Steps to reproduce:**');
    if (m.fcmd) S.push(fence(m.fcmd));
    const fLog = logFor(m.id, 'foothold'); if (fLog.length) S.push(mdBlock(fLog));
    if (m.fevi) S.push('\n**Result:** ' + m.fevi);
    if (m.localPath || m.localShot || m.localSub) {
      S.push('\n**Proof — local.txt:** read with `cat`/`type` from `' + (m.localPath || '<original location>') + '` in an interactive shell, target IP in the same screenshot' + (m.localSub ? '; submitted to the control panel' : '') + '.');
      S.push(img(m.localShot, 'local.txt + ip addr/ipconfig on ' + who));
      S.push('\n> local.txt: `<redacted — submitted in the control panel>`');
    }
    S.push('\n#### Privilege Escalation' + (m.pprereq ? ' — ' + m.pprereq : ''));
    S.push('\n- **Vulnerability explanation:** ' + (m.pprereq || '<the sudo rule / token / writable service / kernel flaw>'));
    S.push('- **Vulnerability fix:** <specific remediation>');
    S.push('- **Severity:** <Critical / High / Medium>');
    S.push('\n**Steps to reproduce:**');
    if (m.pcmd) S.push(fence(m.pcmd));
    if (m.ptrig) S.push('\n- **Trigger:** ' + m.ptrig);
    const pLog = logFor(m.id, 'privesc'); if (pLog.length) S.push(mdBlock(pLog));
    if (m.pevi) S.push('\n**Result:** ' + m.pevi);
    S.push('\n#### Post-Exploitation');
    if (m.rootPath || m.rootShot || m.rootSub) {
      S.push('\n**Proof — proof.txt:** read with `cat`/`type` from `' + (m.rootPath || '<original location>') + '` as root/SYSTEM/admin, target IP in the same screenshot' + (m.rootSub ? '; submitted to the control panel' : '') + '.');
      S.push(img(m.rootShot, 'proof.txt + ip addr/ipconfig on ' + who));
      S.push('\n> proof.txt: `<redacted — submitted in the control panel>`');
    } else {
      S.push('\n_Capture the proof screenshot: flag contents + target IP in one frame, from an interactive shell._');
    }
    const proofLog = logFor(m.id, 'proof'); if (proofLog.length) { S.push('\n**Proof capture**'); S.push(mdBlock(proofLog)); }
    const pivotLog = logFor(m.id, 'pivot'); if (pivotLog.length) { S.push('\n#### Pivoting'); S.push(mdBlock(pivotLog)); }
    const latLog = logFor(m.id, 'lateral'); if (latLog.length) { S.push('\n#### Lateral Movement'); S.push(mdBlock(latLog)); }
    if (m.creds) S.push('\n**Credentials recovered (carried forward):** ' + m.creds);
    return S.join('\n');
  }
  function markdown() {
    const e = state.exam, L = [];
    const standalones = state.machines.filter((m) => m.type !== 'ad');
    const adhosts = state.machines.filter((m) => m.type === 'ad');
    // Title page (YAML front matter for pandoc, plus a visible header)
    L.push('---');
    L.push('title: "' + (e.type || 'OSCP+') + ' Exam Report"');
    L.push('author: "OSID ' + (e.osid || '<OS-XXXXX>') + ' · <your name> · <your email>"');
    L.push('date: "' + (e.date || '<exam date>') + '"');
    L.push('---');
    L.push('\n**CONFIDENTIAL** — OSID ' + (e.osid || '<OS-XXXXX>') + ' · Candidate: &lt;your name&gt; · &lt;your email&gt;' + (e.date ? ' · ' + e.date : ''));
    L.push('\n## 1. Introduction\n\nThis report documents the steps taken to compromise the exam targets, including every command, its output and the proof for each flag, in enough detail for a technically competent reader to reproduce the attacks. Machines are documented in grading order.');
    L.push('\n## 2. Objective\n\nThe objective of this assessment is to compromise each in-scope exam host to the highest privilege available and document the full path, including any lateral movement and privilege escalation required to reach domain compromise in the Active Directory set. Sufficient proof is provided that each objective was met.');
    L.push('\n## 3. Requirements\n\nThe report provides: a non-technical high-level summary with recommendations; a methodology walkthrough with the exact steps and commands per target; each finding with a vulnerability explanation, fix, severity, steps to reproduce, proof-of-concept code where applicable, and a proof screenshot of the required flag files; and any additional items not covered elsewhere.');
    L.push('\n## 4. High-Level Summary\n');
    if (!state.machines.length) L.push('_No machines recorded yet._');
    state.machines.forEach((m) => {
      const bits = [];
      if (m.vuln) bits.push('initial access via ' + m.vuln);
      if (m.pprereq) bits.push('privilege escalation via ' + m.pprereq);
      L.push('- **' + (m.name || 'Unnamed') + '** (' + (m.ip || 'IP?') + ', ' + (m.type === 'ad' ? 'AD set' : 'standalone') + ')' + (bits.length ? ' — ' + bits.join('; ') + '.' : '.'));
    });
    L.push('\n### Recommendations\n');
    const recs = state.machines.filter((m) => m.vuln || m.pprereq)
      .map((m) => '- **' + (m.name || 'Unnamed') + ':** remediate ' + [m.vuln, m.pprereq].filter(Boolean).join(' and ') + '.');
    L.push(recs.length ? recs.join('\n') : '_Give a specific remediation (patch, version or configuration change) for each finding._');
    L.push('\n## 5. Methodologies\n\nThe assessment followed a standard methodology per host: information gathering, service enumeration, exploitation to a foothold, privilege escalation, and post-exploitation evidence capture. Scope was limited to the IP ranges issued in the exam control panel. Persistence was not required and was not established (Maintaining Access). All changes were reverted — see House Cleaning and the Appendix.');
    let n = 0;
    if (standalones.length) {
      L.push('\n## 6. Independent Challenges (Standalone Machines)\n');
      standalones.forEach((m) => { n++; L.push(hostSection(m, n)); L.push(''); });
    }
    if (adhosts.length) {
      L.push('\n## 7. Active Directory Set\n');
      L.push('_Assumed breach: the exam provides a low-privilege domain credential. Each host notes what was carried over (credential, hash, ticket or tunnel) from the previous one._\n');
      L.push('\n### Port Scan Results\n');
      L.push('| Host | IP | Key open ports |');
      L.push('| --- | --- | --- |');
      adhosts.forEach((m) => L.push('| ' + (m.name || '<host>') + ' | ' + (m.ip || '<ip>') + ' | <ports> |'));
      adhosts.forEach((m) => { n++; L.push(hostSection(m, n)); L.push(''); });
    }
    L.push('\n## 8. House Cleaning\n');
    const cleaned = state.machines.filter((m) => m.cleanup || logFor(m.id, 'cleanup').length);
    if (cleaned.length) cleaned.forEach((m) => { L.push('- **' + (m.name || 'Unnamed') + ':** ' + (m.cleanup || 'see log below.')); const cl = logFor(m.id, 'cleanup'); if (cl.length) L.push(mdBlock(cl)); });
    else L.push('_List every change you made (uploaded files, added users, config edits) and confirm you reverted it._');
    L.push('\n## 9. Additional Items — Modified Exploit Code & Notes\n');
    const mods = state.machines.filter((m) => /modif/i.test(m.fsrc || ''));
    if (mods.length) mods.forEach((m) => { L.push('### ' + (m.name || 'Unnamed') + '\n\n- **Source URL:** ' + (m.fsrc || '<url>') + '\n- Paste the full modified exploit below and highlight every change with the reason.'); if (m.fcmd) L.push(fence(m.fcmd)); });
    else L.push('_Paste any modified public exploit here: the original URL, the full edited code, and a highlighted diff with the reason for each change. Unmodified exploits need only their URL._');
    return L.join('\n');
  }

  /* ---------- validator ---------- */
  function validate() {
    const c = [];
    const add = (cls, txt) => c.push({ cls, txt });
    if (!state.machines.length) { add('bad', 'No machines recorded. Add at least one.'); return c; }
    const stand = state.machines.filter((m) => m.type === 'standalone').length;
    const ad = state.machines.filter((m) => m.type === 'ad').length;
    add(ad === 3 ? 'ok' : 'warn', 'AD set hosts recorded: ' + ad + (ad === 3 ? ' (the exam AD set is 3 hosts).' : ' — the OSCP+ AD set is 3 hosts. Confirm this matches your exam.'));
    add(stand ? 'ok' : 'warn', 'Standalone machines recorded: ' + stand + (stand === 3 ? '.' : ' — a typical exam has 3 standalones.'));
    if (ad > 0) {
      const pivotDoc = state.machines.some((m) => /tunnel|pivot|ligolo|chisel|proxychains|port.?forward|socks|sshuttle|plink/i.test(m.route) || logFor(m.id, 'pivot').length);
      add(pivotDoc ? 'ok' : 'warn', 'AD set: ' + (pivotDoc ? 'a pivot/tunnel to the internal network is documented.' : 'no pivot/tunnel documented — show how you reached hosts that are not directly routable from Kali.'));
    }
    state.machines.forEach((m) => {
      const n = m.name || '(unnamed)';
      machineChecks(m).forEach((ch) => add(ch.cls, n + ': ' + ch.txt));
    });
    add('warn', 'Packaging: export to PDF, compress to a password-free .7z named OSCP-OS-XXXXX-Exam-Report.7z (≤200 MB), upload within 24h, verify the MD5, keep the receipt.');
    return c;
  }
  // Per-host checks, shared by the end validator and the live per-card indicators so they never drift.
  function machineChecks(m) {
    const r = [], push = (cls, short, txt) => r.push({ cls, short, txt });
    if (!m.ip) push('bad', 'IP', 'no IP recorded.');
    const reuseRoute = /pass-?the-?hash|\bpth\b|reuse|spray|pass-?the-?ticket|\bticket\b|relay/i.test(m.route);
    const reused = m.type === 'ad' && (reuseRoute || (!m.fcmd && !logFor(m.id, 'foothold').length && !!m.route));
    if (reused) {
      push(m.route ? 'ok' : 'bad', 'access', 'initial access by credential reuse — access route ' + (m.route ? 'documented.' : 'NOT documented; name the credential used and the host it came from.'));
    } else {
      const fOk = (m.fcmd || logFor(m.id, 'foothold').length) && m.fevi;
      push(fOk ? 'ok' : 'bad', 'access', 'initial access ' + (fOk ? 'has commands and success evidence.' : 'is missing commands or success evidence.'));
    }
    const pOk = (m.pcmd || logFor(m.id, 'privesc').length) && m.pevi;
    push(pOk ? 'ok' : (m.type === 'standalone' ? 'bad' : 'warn'), 'privesc', 'privilege escalation ' + (pOk ? 'has commands and success evidence.' : 'is missing commands or success evidence.'));
    const flags = [];
    if (m.localPath || m.localSub || m.type === 'standalone') flags.push(['local.txt', m.localShot]);
    if (m.rootPath || m.rootSub || m.type === 'standalone') flags.push(['proof.txt', m.rootShot]);
    if (!flags.length) flags.push(['proof', m.localShot || m.rootShot]);
    flags.forEach(([name, shot]) => push(shot ? 'ok' : 'bad', name + ' shot', name + ' proof screenshot ' + (shot ? 'recorded.' : 'missing — each flag needs its own screenshot.')));
    push(m.interactive ? 'ok' : 'bad', 'shell', 'interactive-shell proof ' + (m.interactive ? 'confirmed.' : 'NOT confirmed — a web shell or single command result scores zero.'));
    push(m.ipInShot ? 'ok' : 'bad', 'IP-in-shot', 'IP-in-screenshot ' + (m.ipInShot ? 'confirmed.' : 'NOT confirmed — the target IP must be in the same screenshot as each flag, or the machine scores zero.'));
    const needSub = [];
    if ((m.localPath || m.localShot) && !m.localSub) needSub.push('local.txt');
    if ((m.rootPath || m.rootShot) && !m.rootSub) needSub.push('proof.txt');
    if (needSub.length) push('warn', 'submit', 'not marked submitted — ' + needSub.join(', ') + '. Submit values in the control panel before the exam ends.');
    if (m.creds && !/\bfrom\b|\bvia\b|source|dump|lsass|sam\b|ntds|config|\.xml|\.conf|history|\(/i.test(m.creds)) push('warn', 'creds src', 'credentials recorded — note where each one came from so reuse on another host is reproducible.');
    if (m.fsrc && /exploit|poc|\.py|\.rb|\.c|msfvenom|github/i.test(m.fsrc) && !/http|msfvenom|modified|unchanged|original/i.test(m.fsrc)) push('warn', 'exploit src', 'exploit source noted — include the URL and any modifications (changed lines + why) so it is reproducible.');
    if (!m.cleanup) push('warn', 'cleanup', 'no cleanup/state-change note.');
    return r;
  }
  function renderCardChecks(m) {
    const box = document.querySelector('[data-checks="' + m.id + '"]');
    if (!box) return;
    const checks = machineChecks(m);
    const bad = checks.filter((x) => x.cls === 'bad').length;
    const lead = bad ? '<span class="rb-chip bad">' + bad + ' blocking</span>' : '<span class="rb-chip ok">ready</span>';
    box.innerHTML = lead + checks.map((x) => '<span class="rb-chip ' + x.cls + '" title="' + esc(x.txt) + '">' + esc(x.short) + '</span>').join('');
  }
  function renderValidator() {
    const checks = validate();
    const bad = checks.filter((x) => x.cls === 'bad').length;
    const warn = checks.filter((x) => x.cls === 'warn').length;
    const ok = checks.filter((x) => x.cls === 'ok').length;
    const score = $('rb-score');
    score.textContent = bad ? (bad + ' blocking issue' + (bad === 1 ? '' : 's') + ' · ' + warn + ' to review · ' + ok + ' ok')
      : (warn ? ('No blocking issues · ' + warn + ' to review · ' + ok + ' ok') : ('All checks passed · ' + ok + ' ok'));
    score.style.color = bad ? 'var(--bad,#e5736a)' : (warn ? 'var(--warn,#d9a441)' : 'var(--ok,#4caf50)');
    $('rb-checks').innerHTML = checks.map((x) => `<div class="rb-check ${x.cls}">${esc(x.txt)}</div>`).join('');
  }

  /* ---------- preview / export ---------- */
  function renderPreview() {
    const md = markdown();
    const pv = $('rb-preview');
    pv.textContent = state.machines.length ? md : 'Add a machine to start building the report.';
    $('rb-preview-count').textContent = state.machines.length ? (state.machines.length + ' machine' + (state.machines.length === 1 ? '' : 's') + ' · ' + md.length + ' chars') : '';
  }
  let pvT, vT;
  function schedulePreview() { clearTimeout(pvT); pvT = setTimeout(renderPreview, 150); }
  function scheduleValidate() { clearTimeout(vT); vT = setTimeout(renderValidator, 150); }

  function download(name, text, mime) {
    try { const b = new Blob([text], { type: mime || 'text/plain' }); const u = URL.createObjectURL(b); const a = document.createElement('a'); a.href = u; a.download = name; a.click(); setTimeout(() => URL.revokeObjectURL(u), 1000); }
    catch (e) { alert('Download unavailable in this context. Select the preview text and copy it manually.'); }
  }
  function copyMd() {
    const md = markdown();
    const done = () => { const b = $('rb-copy-md'); const t = b.textContent; b.textContent = 'copied'; setTimeout(() => { b.textContent = t; }, 1400); };
    if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(md).then(done, () => fallbackCopy(md));
    else fallbackCopy(md);
  }
  function fallbackCopy(text) { const ta = document.createElement('textarea'); ta.value = text; ta.style.position = 'fixed'; ta.style.opacity = '0'; document.body.appendChild(ta); ta.select(); try { document.execCommand('copy'); } catch (e) { } ta.remove(); }

  function renderAll() { renderMeta(); renderMachines(); renderLogHosts(); renderLog(); renderPreview(); renderValidator(); }

  /* ---------- periodic backup reminder ---------- */
  const EXPORT_KEY = 'oscp-report-exported-v1', BACKUP_INTERVAL = 20 * 60 * 1000;
  function lastExport() { try { return Number(store && store.get ? store.get(EXPORT_KEY) : localStorage.getItem(EXPORT_KEY)) || 0; } catch (e) { return 0; } }
  function markExported() { try { store && store.set ? store.set(EXPORT_KEY, String(Date.now())) : localStorage.setItem(EXPORT_KEY, String(Date.now())); } catch (e) { } const el = $('rb-backup-reminder'); if (el) el.hidden = true; }
  function hasReportData() { return state.machines.length > 0 || (Array.isArray(state.log) && state.log.length > 0); }
  function setupBackupReminder() {
    const actions = $('rb-export-json') && $('rb-export-json').closest('.rb-actions');
    if (!actions) return;
    const el = document.createElement('div');
    el.className = 'callout warn'; el.id = 'rb-backup-reminder'; el.hidden = true;
    el.innerHTML = '<strong>Back up your work.</strong> This report lives only in this browser — export a copy so a cleared cache or a closed tab cannot erase it. <button class="btn" type="button" id="rb-backup-now">Export JSON backup now</button> <button class="btn" type="button" id="rb-backup-snooze">Remind me later</button>';
    actions.parentNode.insertBefore(el, actions);
    $('rb-backup-now').addEventListener('click', () => { download((state.exam.osid || 'OSCP') + '-report-backup.json', JSON.stringify(state, null, 2), 'application/json'); markExported(); });
    $('rb-backup-snooze').addEventListener('click', markExported);
    if (!lastExport()) markExported();
    const check = () => { const e = $('rb-backup-reminder'); if (e) e.hidden = !(hasReportData() && Date.now() - lastExport() >= BACKUP_INTERVAL); };
    setInterval(check, 60 * 1000); check();
  }

  /* ---------- wire up ---------- */
  function init() {
    if (!$('rb-machines')) return; // not on this page
    $('rb-add-standalone').addEventListener('click', () => { state.machines.push(machine('standalone')); save(); renderAll(); });
    $('rb-add-ad').addEventListener('click', () => { state.machines.push(machine('ad')); save(); renderAll(); });
    $('rb-from-tracker').addEventListener('click', importTracker);
    $('rb-log-add').addEventListener('click', addLog);
    $('rb-log-cmd').addEventListener('keydown', (ev) => { if ((ev.ctrlKey || ev.metaKey) && ev.key === 'Enter') addLog(); });
    $('rb-copy-md').addEventListener('click', copyMd);
    $('rb-download-md').addEventListener('click', () => download((state.exam.osid || 'OSCP') + '-report.md', markdown(), 'text/markdown'));
    $('rb-export-json').addEventListener('click', () => { download((state.exam.osid || 'OSCP') + '-report-backup.json', JSON.stringify(state, null, 2), 'application/json'); markExported(); });
    $('rb-import-json').addEventListener('change', (ev) => {
      const file = ev.target.files && ev.target.files[0]; if (!file) return;
      const r = new FileReader();
      r.onload = () => { try { const o = JSON.parse(r.result); if (!valid(o)) throw new Error('shape'); if (!confirm('Replace the current report with the imported backup?')) return; state = o; if (!Array.isArray(state.log)) state.log = []; save(); renderAll(); } catch (e) { alert('Not a valid report backup JSON.'); } ev.target.value = ''; };
      r.readAsText(file);
    });
    $('rb-clear').addEventListener('click', () => { if (!confirm('Clear ALL report data in this browser? Export a backup first if unsure.')) return; state = fresh(); save(); renderAll(); });
    renderAll();
    setupBackupReminder();
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init, { once: true });
  else init();
})();
