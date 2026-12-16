/* Per-viewer section collapse. UI-only: no note content changes, no network, no analytics.
   Hides section bodies in place (never restructures the DOM), so direct-child CSS is preserved.
   Opt in per page with <main data-collapse="SELECTOR"> where SELECTOR matches the section headings
   (e.g. "h2" for phase/primitive sections, ".svc h3" for per-service blocks). */
(() => {
  'use strict';
  const main = document.querySelector('main[data-collapse]');
  if (!main) return;
  const headSel = main.dataset.collapse.trim();
  if (!headSel) return;
  const page = location.pathname.split('/').pop() || 'index.html';
  const KEY = 'collapse:' + page;
  const defaultExpanded = main.dataset.collapseDefault === 'expanded';

  const validLayout=value=>value&&typeof value==='object'&&!Array.isArray(value)&&Object.values(value).every(v=>v===1||v===true);
  let saved = window.OSCPStore.json(KEY, {}, validLayout);
  window.OSCPStore.subscribe(KEY,()=>{saved=window.OSCPStore.json(KEY,{},validLayout)});
  const persist = () => window.OSCPStore.set(KEY, JSON.stringify(saved));
  main.querySelectorAll('.bar,.transfer-picker').forEach(el => { el.dataset.layoutUi = ''; });

  const sections = [];          // {head, body:[Element]}
  const byId = new Map();       // head.id -> section

  main.querySelectorAll(headSel).forEach(head => {
    if (!head.id || head.closest('[data-layout-ui]')) return;
    const body = [];
    let n = head.nextElementSibling;
    while (n && !n.matches(headSel)) {
      if (!n.hasAttribute('data-layout-ui')) body.push(n);
      n = n.nextElementSibling;
    }
    if (!body.length) return;                      // nothing to fold
    body.forEach(el => el.setAttribute('data-sec-id', head.id));
    const sec = { head, body };
    sections.push(sec); byId.set(head.id, sec);

    head.classList.add('collapsible-h');
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'sec-toggle';
    btn.setAttribute('aria-expanded', 'true');
    btn.textContent = '▾';
    btn.title = 'Collapse or expand this section';
    const sectionName = head.textContent.trim().replace(/\s+/g, ' ');
    btn.setAttribute('aria-label', `Collapse ${sectionName}`);
    btn.addEventListener('click', e => { e.preventDefault(); e.stopPropagation(); toggle(sec); });
    head.prepend(btn);
    head.addEventListener('click', e => {
      if (e.target.closest('a,button,input,select,textarea')) return;
      toggle(sec);
    });
  });
  if (!sections.length) return;

  function setState(sec, collapsed, remember = true) {
    sec.body.forEach(el => el.classList.toggle('sec-hidden', collapsed));
    sec.head.classList.toggle('is-collapsed', collapsed);
    const btn = sec.head.querySelector('.sec-toggle');
    if (btn) {
      btn.textContent = collapsed ? '▸' : '▾';
      btn.setAttribute('aria-expanded', String(!collapsed));
      const sectionName = sec.head.textContent.trim().replace(/^[▸▾]\s*/, '').replace(/\s+/g, ' ');
      btn.setAttribute('aria-label', `${collapsed ? 'Expand' : 'Collapse'} ${sectionName}`);
    }
    if (remember) {
      if (collapsed) saved[sec.head.id] = 1; else delete saved[sec.head.id];
      persist();
    }
  }
  const toggle = sec => setState(sec, !sec.head.classList.contains('is-collapsed'));

  // Restore persisted collapsed state (skip the section the current hash points into).
  let openId = null;
  if (location.hash) {
    try {
      const t = document.getElementById(decodeURIComponent(location.hash.slice(1)));
      const anc = t && (t.matches(headSel) ? t : t.closest('[data-sec-id]') || (t.tagName === 'SECTION' && t.querySelector(headSel)));
      openId = anc ? (anc.matches(headSel) ? anc.id : anc.getAttribute('data-sec-id')) : null;
    } catch { /* ignore */ }
  }
  // First visit (no saved state for this page): open collapsed so the page
  // presents as a scannable list of section headers instead of a full wall of
  // content — the section a deep link/search points into stays open. After any
  // interaction the per-viewer saved state governs, and "Expand all" persists.
  if (saved.__v) {
    sections.forEach(sec => { if (saved[sec.head.id] && sec.head.id !== openId) setState(sec, true); });
  } else {
    // Short narrative/study pages may opt into an expanded first visit.
    if (!defaultExpanded) {
      const keepOpen = openId || (sections[0] && sections[0].head.id);
      sections.forEach(sec => { if (sec.head.id !== keepOpen) setState(sec, true); });
    }
    saved.__v = 1; persist();
  }

  // Exam mode: hide beyond-exam content (sections/drawers tagged HTB or Advanced).
  // Use the same preference as navigation and recognition. A fresh
  // visit starts in OSCP mode; an explicit OSCP-mode choice stays in effect.
  const EXAM_KEY = 'examMode';
  const examReady = Boolean(window.REFERENCE_READING && window.REFERENCE_WORKFLOWS);
  let examOn;
  examOn = examReady && window.OSCPStore.get(EXAM_KEY) === '1';

  const htbSections = sections.filter(s => s.head.dataset.scope === 'beyond-exam');
  const htbDrawers = [...main.querySelectorAll('details[data-scope="beyond-exam"]')];
  const hasScopedContent = htbSections.length > 0 || htbDrawers.length > 0;
  htbSections.forEach(s => s.head.classList.add('beyond-exam'));   // accent when shown
  htbDrawers.forEach(d => d.classList.add('beyond-exam'));

  // One compact View menu instead of a permanent row of layout controls.
  const bar = document.createElement('details');
  bar.className = 'view-controls';
  bar.setAttribute('data-layout-ui', '');
  bar.innerHTML =
    '<summary>View</summary><div class="view-menu">' +
    '<button type="button" class="btn" data-cc="collapse" title="Close every section and content drawer on this page">Collapse sections</button>' +
    '<button type="button" class="btn" data-cc="expand" title="Open every section and content drawer on this page">Expand sections</button>' +
    '<button type="button" class="btn cc-exam" data-cc="exam" title="Toggle the site-wide OSCP-focused view"></button>' +
    '<button type="button" class="btn view-reset" data-cc="reset" title="Clear saved section-collapse preferences; checklist and tracker data are unchanged">Reset saved layout</button>' +
    '</div>';

  // Thin legend strip: current mode + badge key (no controls of its own).
  const banner = document.createElement('div');
  banner.className = 'exam-banner';
  banner.setAttribute('data-layout-ui', '');
  const LEGEND = '<span class="tag ban">BANNED</span> prohibited behavior · ' +
    '<span class="tag advanced">STUDY</span> reading priority · ' +
    '<span class="tag care">CHECK</span> prerequisites or restrictions';
  const examBtn = bar.querySelector('.cc-exam');

  // In OSCP mode the page's jump menu and topic list skip training-only topics.
  const scopedTarget = id => {
    const t = id && document.getElementById(id);
    return !!t && (!!t.closest('[data-scope="beyond-exam"]') || htbSections.some(s => s.head === t || s.body.some(el => el === t || el.contains(t))));
  };
  function scopedVisibility() {
    const hideListing = examOn && document.body.dataset.studyVisibility !== 'full';
    main.querySelectorAll('#section-jump option[value]').forEach(o => { const h = hideListing && scopedTarget(o.value); o.hidden = h; o.disabled = h; });
    document.querySelectorAll('.topic-list a[href^="#"]').forEach(a => a.closest('li')?.classList.toggle('exam-scope-hidden', hideListing && scopedTarget(a.getAttribute('href').slice(1))));
    htbSections.forEach(s => { const hide=examOn&&!s.head.hasAttribute('data-exam-preview');s.head.classList.toggle('htb-hidden',hide);s.body.forEach(el=>el.classList.toggle('htb-hidden',hide)); });
    htbDrawers.forEach(d=>d.classList.toggle('htb-hidden',examOn&&!d.hasAttribute('data-exam-preview')));
  }
  window.addEventListener('exam-preview-sync',scopedVisibility);
  function applyExam(on,rememberMode=true) {
    on=examReady&&on;
    examOn = on;
    if(rememberMode&&examReady)window.OSCPStore.set(EXAM_KEY, on ? '1' : '0');
    document.body.classList.toggle('exam-mode', on);
    window.dispatchEvent(new CustomEvent('exam-mode-sync', { detail: { on } }));
    scopedVisibility();
    if (examBtn) {
      examBtn.disabled=!examReady;
      examBtn.setAttribute('aria-pressed', String(on));
      examBtn.textContent = !examReady ? 'OSCP mode unavailable' : on ? 'OSCP mode: on' : 'OSCP mode: off';
    }
    if (hasScopedContent) {
      banner.classList.toggle('full', !on);
      banner.innerHTML = (on ? '<strong>OSCP mode.</strong> Exam notes first; training shortcuts hidden. '
                             : '<strong>Full reference.</strong> Training shortcuts visible. ') + LEGEND;
    }
  }

  // Expose the same persisted preference to the global All Pages menu.
  window.__setExamMode = (on,rememberMode=true) => applyExam(Boolean(on),rememberMode);

  // Content <details> drawers to fold/unfold alongside sections — excludes UI
  // chrome (the topics directory and command legend) so "expand all" flattens
  // the actual content, not the page's own navigation helpers.
  const drawers = () => [...main.querySelectorAll('details')]
    .filter(d => !d.hasAttribute('data-layout-ui') &&
      d.id !== 'topic-directory' &&
      !d.classList.contains('command-legend') &&
      !d.classList.contains('view-controls') &&
      !d.classList.contains('fill-bar'));
  window.__expandAllReading=()=>{
    sections.forEach(sec=>setState(sec,false,false));drawers().forEach(drawer=>drawer.open=true);
  };

  bar.addEventListener('click', e => {
    const b = e.target.closest('button[data-cc]'); if (!b) return;
    if (b.dataset.cc === 'collapse') { sections.forEach(s => setState(s, true)); drawers().forEach(d => { d.open = false; }); }
    else if (b.dataset.cc === 'expand') { sections.forEach(s => setState(s, false)); drawers().forEach(d => { d.open = true; }); }
    else if (b.dataset.cc === 'exam') applyExam(!examOn);
    else if (b.dataset.cc === 'reset') {
      window.OSCPStore.remove(KEY);
      saved = {};
      sections.forEach(s => setState(s, !defaultExpanded));
      if (!defaultExpanded && sections[0]) setState(sections[0], false);
      drawers().forEach(d => { d.open = false; });
      saved.__v = 1; persist();
      const label = b.textContent; b.textContent = 'reset ✓';
      setTimeout(() => { b.textContent = label; }, 1600);
    }
    bar.open = false;
    bar.querySelector('summary').focus({preventScroll:true});
  });
  document.addEventListener('click', e => {
    if (bar.open && !bar.contains(e.target)) bar.open = false;
  });
  document.addEventListener('keydown', e => {
    if (e.key === 'Escape' && bar.open) {
      bar.open = false;
      bar.querySelector('summary')?.focus();
    }
  });

  const toolbar = main.querySelector('.jump-toolbar');
  const anchor = toolbar || main.querySelector('.topic-directory') || main.querySelector('h1');
  if (toolbar) {
    const expandAllBtn = document.createElement('button');
    expandAllBtn.type = 'button';
    expandAllBtn.className = 'btn expand-all';
    expandAllBtn.textContent = 'Expand all';
    expandAllBtn.title = 'Open every section on this page so browser Find reaches all of it';
    expandAllBtn.addEventListener('click', () => { sections.forEach(s => setState(s, false)); drawers().forEach(d => { d.open = true; }); expandAllBtn.blur(); });
    toolbar.append(expandAllBtn, bar);
    if (hasScopedContent) toolbar.insertAdjacentElement('afterend', banner);
  } else if (anchor) {
    anchor.insertAdjacentElement('afterend', bar);
    if (hasScopedContent) bar.insertAdjacentElement('afterend', banner);
  } else {
    if (hasScopedContent) main.prepend(banner);
    main.prepend(bar);
  }
  applyExam(examOn);
  window.OSCPStore.subscribe(EXAM_KEY,value=>applyExam(value==='1',false));

  // Let navigation.js reveal a target inside a collapsed section. If the
  // A selected training topic opens a labeled local preview. It never changes
  // the viewer's site-wide OSCP-mode preference.
  window.__expandContaining = (target, options = {}) => {
    if (!target || !target.matches) return;
    const containing = sections.filter(sec => sec.head === target || sec.body.some(el => el === target || el.contains(target)) || ((options.includeDescendants || target.tagName === 'SECTION') && target.contains(sec.head)));
    const drawer = target.closest('details[data-scope="beyond-exam"]');
    const beyond = Boolean(drawer || containing.some(sec => htbSections.includes(sec)));
    if (beyond && examOn && options.allowScope !== false) {
      window.__previewExamTopic?.(target);
      window.__navAnnounce?.('Training preview opened. OSCP mode remains on.');
    }
    containing.forEach(sec => setState(sec, false, options.remember !== false));
  };
  let filterSnapshot = null;
  window.__filterReveal = (active, matches) => {
    if (!active) {
      if (filterSnapshot) {
        filterSnapshot.sections.forEach(([sec,closed]) => setState(sec,closed,false));
        filterSnapshot.drawers.forEach(([drawer,open]) => { drawer.open=open; });
        filterSnapshot=null;
      }
      return;
    }
    if (!filterSnapshot) filterSnapshot={
      sections:sections.map(sec=>[sec,sec.head.classList.contains('is-collapsed')]),
      drawers:drawers().map(drawer=>[drawer,drawer.open])
    };
    matches.forEach(target => {
      if (target.closest('.htb-hidden')) return;
      window.__expandContaining(target,{remember:false,allowScope:false,includeDescendants:true});
      if (target.matches('details')) target.open=true;
      drawers().forEach(drawer => {
        if (target.contains(drawer) && !drawer.closest('.htb-hidden')) drawer.open=true;
      });
      for (let parent=target.parentElement;parent&&parent!==main;parent=parent.parentElement) {
        if (parent.tagName==='DETAILS'&&!parent.hasAttribute('data-layout-ui')) parent.open=true;
      }
    });
  };
})();
