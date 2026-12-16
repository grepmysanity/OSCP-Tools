/* Local-only navigation. No telemetry, remote search, or changes to saved notes. */
(() => {
  'use strict';
  const page = location.pathname.split('/').pop() || 'index.html';
  const site = window.REFERENCE_SITE || null;
  // Full-text data is intentionally loaded only when Search opens. Every page
  // retains immediately available title-only navigation when offline or blocked.
  let indexReady = Array.isArray(window.REFERENCE_SEARCH) && window.REFERENCE_SEARCH.length > 0;
  // Offline search must cover the whole catalog, not just the 56 initially
  // visible links. Phase 7's extended library is rendered after navigation.js.
  const fallbackCatalog = new Map();
  const addFallbackPage = (file, label) => {
    if (!/^[a-z0-9.-]+\.html$/i.test(file) || !label?.trim() || fallbackCatalog.has(file)) return;
    fallbackCatalog.set(file, {
      file, anchor:'main-content', page:label, title:label, section:label,
      group:'Pages', text:'Page-title search only. Use browser Find within this page for more detail.'
    });
  };
  for (const link of document.querySelectorAll('.directory-grid a[href]')) {
    const url = new URL(link.href, location.href);
    if (url.origin === location.origin && !url.hash) {
      addFallbackPage(url.pathname.split('/').pop(), link.textContent.trim());
    }
  }
  for (const group of site?.groups || []) {
    for (const item of group.pages || []) addFallbackPage(item.file, item.label);
  }
  for (const item of window.REFERENCE_EXTRA_PAGES || []) addFallbackPage(item.file, item.label);
  addFallbackPage('index.html', site?.home?.title || 'Home');
  const pageFallback = [...fallbackCatalog.values()];
  let index = indexReady ? window.REFERENCE_SEARCH : [...pageFallback,...(window.StudyModes?.fallbackSearchEntries() || [])];
  const reading = window.REFERENCE_READING;
  const examReady = typeof reading?.tier === 'function' && Boolean(window.REFERENCE_WORKFLOWS);
  const tier = (file,anchor='') => window.StudyModes?.tier(file,anchor) || reading?.tier(file,anchor) || 'primary';
  // BEGIN DECISION NAV HELPERS — pure selection, also checked without a browser.
  function taskNavChoices(catalog, file, focused) {
    const group = catalog.groups.find(item => item.pages.some(p => p.file === file));
    const groupLink = item => ({label:item.label,file:item.pages[0].file,current:item===group});
    if (!focused || !catalog.focusNav?.length) return catalog.groups.map(groupLink);
    const selected = catalog.focusNav.find(item => item.activeFiles?.includes(file))
      || catalog.focusNav.find(item => item.groupIds?.includes(group?.id));
    const choices = catalog.focusNav.map(item => ({...item,current:item===selected}));
    if (group && !selected) choices.push(groupLink(group));
    return choices;
  }
  function taskTabChoices(catalog, file, focused, classify = () => 'primary') {
    const group = catalog.groups.find(item => item.pages.some(p => p.file === file));
    if (!group) return [];
    if (group.id === 'cards') return group.pages.filter(item => item.file === 'quick-cards.html' || item.file === file);
    if (!focused) return group.pages;
    const requested = catalog.taskTabs?.[file] || catalog.primaryTabs?.[group.id];
    const available = catalog.groups.flatMap(item => item.pages);
    if (requested) return [...new Set([file,...requested])]
      .map(name => available.find(item => item.file === name))
      .filter(item => item && (classify(item.file) === 'primary' || item.file === file)).slice(0,4);
    return group.pages.filter(item => classify(item.file) === 'primary' || item.file === file);
  }
  // END DECISION NAV HELPERS
  function alignCurrentTab(){
    const tabs=document.querySelector('.page-tabs'),active=tabs?.querySelector('[aria-current="page"]');
    if(!active)return;
    const box=tabs.getBoundingClientRect(),item=active.getBoundingClientRect();
    if(item.left<box.left||item.right>box.right)tabs.scrollLeft+=item.left-box.left-(tabs.clientWidth-item.width)/2;
  }
  function renderSiteNav(on) {
    if (!site) return;
    const esc = value => String(value).replace(/[&<>"']/g, ch => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#x27;'}[ch]));
    const currentGroup = site.groups.find(group => group.pages.some(item => item.file === page));
    const groups = document.querySelector('.site-groups');
    if (groups) {
      groups.innerHTML = taskNavChoices(site,page,on).map(item => {
        const href = item.file + (item.anchor ? `#${encodeURIComponent(item.anchor)}` : '');
        const current = item.current ? ' aria-current="true"' : '';
        const cls = item.file === 'exam.html' ? ' class="exam-tab"' : '';
        return `<a${cls} href="${esc(href)}"${current}>${esc(item.label)}</a>`;
      }).join('');
    }
    const tabs = document.querySelector('.page-tabs');
    if (tabs) {
      if (!currentGroup) tabs.remove();
      else {
        tabs.setAttribute('aria-label', on && site.taskTabs?.[page] ? 'Related task pages' : `${currentGroup.label} pages`);
        tabs.innerHTML = taskTabChoices(site,page,on,tier).map(item =>
          `<a href="${esc(item.file)}"${item.file === page ? ' aria-current="page"' : ''}>${esc(item.label)}</a>`
        ).join('');
        alignCurrentTab();
      }
    }
    const grid = document.querySelector('.directory-grid');
    if (grid) {
      const home = `<div class="directory-home"><b>Home</b><a href="${esc(site.home.file)}"${page === site.home.file ? ' aria-current="page"' : ''}>${esc(site.home.title || site.home.label)}</a></div>`;
      const columns = site.groups.map(group => {
        const pages=group.pages.filter(item=>!on||tier(item.file)==='primary');
        return pages.length?`<div><b>${esc(group.label)}</b>${pages.map(item =>
        `<a href="${esc(item.file)}"${item.file === page ? ' aria-current="page"' : ''}>${esc(item.label)}</a>`
        ).join('')}</div>`:'';
      }).join('');
      const extraPages=site.groups.flatMap(group=>group.pages).filter(item=>tier(item.file)!=='primary');
      const extras=on?`<details class="directory-more"${extraPages.some(item=>item.file===page)?' open':''}><summary>More reference pages (${extraPages.length})</summary><p>Extra explanation and study material. Reading priority does not determine exam permission.</p>${extraPages.map(item=>`<a href="${esc(item.file)}"${item.file===page?' aria-current="page"':''}>${esc(item.label)}</a>`).join('')}</details>`:'';
      const shortcuts = `<div class="directory-shortcuts"><b>${on?'Exam task shortcuts':'Direct section shortcuts'}</b>${(on?reading?.examShortcuts:site.shortcuts || []).map(item =>
        `<a href="${esc(item.file)}#${encodeURIComponent(item.anchor)}">${esc(item.label)}</a>`
      ).join('')}</div>`;
      const mode = `<div class="directory-mode"><b>${on?'OSCP mode':'Full reference'}</b><span>${on?'Exam notes come first. Use More reference pages or include study topics in Search for extra detail.':'All pages are available. Turn on OSCP mode in the header for exam-focused navigation and search.'}</span><span>Visibility is a reading choice. Check the <a href="exam.html#redlines">exam restrictions</a> before using a technique.</span></div>`;
      // Other shared enhancements attach persistent navigation widgets here.
      // Preserve their DOM nodes (including open state and keyboard focus)
      // whenever the reading/exam mode rebuilds the core directory links.
      const recentWidget=grid.querySelector(':scope > .directory-recent');
      const libraryWidget=grid.querySelector(':scope > .directory-extras');
      grid.innerHTML = home + columns + extras + shortcuts + mode;
      if(recentWidget)grid.prepend(recentWidget);
      if(libraryWidget)grid.append(libraryWidget);
    }
    const brand = document.querySelector('.brand');
    if (brand && page === site.home.file) brand.setAttribute('aria-current','page');
  }
  const $ = selector => document.querySelector(selector);
  const all = selector => [...document.querySelectorAll(selector)];
  // Printing includes conditional recipes, then restores the viewer's disclosure state.
  const printDisclosures = new Map();
  window.addEventListener('beforeprint', () => {
    all('main details').filter(node => !node.matches('.view-controls,.fill-bar,.topic-directory,.static-phase-navigation'))
      .forEach(node => { if (!printDisclosures.has(node)) printDisclosures.set(node,node.open); node.open=true; });
  });
  window.addEventListener('afterprint', () => {
    printDisclosures.forEach((open,node) => { node.open=open; });
    printDisclosures.clear();
  });
  const modeSwitch = document.createElement('button');
  modeSwitch.type='button';modeSwitch.className='reference-mode-switch btn';modeSwitch.dataset.globalExam='';
  $('.search-launch')?.insertAdjacentElement('beforebegin',modeSwitch);
  const status = document.createElement('div');
  status.className = 'navigation-status';
  status.setAttribute('role', 'status');
  status.setAttribute('aria-live', 'polite');
  document.body.append(status);
  let noticeTimer;
  const announce = message => {
    status.textContent = message;
    clearTimeout(noticeTimer);
    noticeTimer = setTimeout(() => { status.textContent = ''; }, 3200);
  };
  window.__navAnnounce = announce;

  // Keep legacy positional checklist URLs working while the rendered rows use
  // permanent content-derived IDs. Old hashes are upgraded after resolution.
  const legacyChecklistTargets = new Map();
  if (page === 'cheatsheet.html') {
    all('#list .phase').forEach((node, i) => { legacyChecklistTargets.set(`checklist-phase-${i}`, node); });
    all('#list .row').forEach((node, i) => { legacyChecklistTargets.set(`checklist-item-${i}`, node); });
  }
  const localSearch = $('#q');
  if (localSearch) {
    if (!localSearch.hasAttribute('aria-label')) localSearch.setAttribute('aria-label', 'Filter notes on this page');
    localSearch.setAttribute('aria-keyshortcuts', '/ Escape');
    document.addEventListener('keydown',event=>{
      if(event.defaultPrevented)return;
      const editing=/input|textarea|select/i.test(document.activeElement.tagName)||document.activeElement.isContentEditable;
      if(event.key==='/'&&!localSearch.disabled&&!editing&&!event.ctrlKey&&!event.metaKey&&!event.altKey){event.preventDefault();localSearch.focus();localSearch.select()}
      if(event.key==='Escape'&&document.activeElement===localSearch){localSearch.value='';localSearch.dispatchEvent(new Event('input',{bubbles:true}));localSearch.blur()}
    });
  }
  const tagRoles = {
    ban:'Banned or prohibited', danger:'State-changing or destructive',
    care:'Check or conditional', core:'Core priority',
    htb:'Training priority', advanced:'Study priority',
    ok:'Reference metadata', second:'Reference metadata', manual:'Reference metadata',
    info:'Reference metadata', source:'Reference metadata'
  };
  all('.tag').forEach(tag => {
    const role = [...tag.classList].map(name => tagRoles[name]).find(Boolean);
    if (role) { tag.dataset.tagRole = role; if (!tag.title) tag.title = role; }
  });
  // Only tables that need horizontal scrolling become keyboard targets.
  // Code blocks are handled in interface-enhancements.js after measuring
  // actual overflow, so hundreds of short snippets do not crowd the Tab order.
  all('main table').forEach(table => {
    const cols = Math.max(1,...[...table.rows].map(row=>[...row.cells].reduce((n,cell)=>n+(cell.colSpan||1),0)));
    table.classList.add('readable-reference-table');
    table.style.setProperty('--reference-table-min', `${Math.min(1200,Math.max(440,cols*220))}px`);
    let wrapper=table.parentElement;
    if(!wrapper.matches('.table-wrap,.twrap,.coverage-table-scroll,.reference-table-scroll')){
      wrapper=document.createElement('div');table.before(wrapper);wrapper.append(table);
    }
    wrapper.classList.add('reference-table-scroll');
  });
  all('.table-wrap,.reference-table-scroll').forEach(node => {
    const refresh = () => {
      const overflowing = node.scrollWidth > node.clientWidth + 3;
      if (overflowing) {
        node.tabIndex = 0;
        node.setAttribute('role', 'group');
        node.setAttribute('aria-label', 'Wide reference table; use arrow keys to scroll');
      } else {
        node.removeAttribute('tabindex');
        node.removeAttribute('role');
        node.removeAttribute('aria-label');
      }
    };
    refresh();
    window.addEventListener('resize', refresh, {passive:true});
  });
  all('table').forEach(table=>{
    const caption=table.querySelector('caption');
    if(caption?.textContent.trim()==='Reference reference table'){
      const headings=all('main h1,main h2,main h3,main h4').filter(h=>h.compareDocumentPosition(table)&Node.DOCUMENT_POSITION_FOLLOWING);
      caption.textContent=(headings.at(-1)?.textContent.trim()||'Reference')+' — '+[...table.querySelectorAll('thead th')].map(h=>h.textContent.trim()).filter(Boolean).join(', ');
    }
  });
  all('.operator-card>summary,.test-drawer>summary').forEach(summary=>{
    const title=document.createElement('span');title.className=summary.parentElement.classList.contains('operator-card')?'operator-title':'drawer-title';
    while(summary.firstChild)title.append(summary.firstChild);
    summary.append(title);
  });

  const header = $('.site-header');
  if(!examReady){
    const notice=document.createElement('aside');notice.className='script-fallback wrap';notice.dataset.layoutUi='';notice.setAttribute('role','status');
    notice.append(document.createTextNode('Exam classification did not load. Showing the full reference; the saved OSCP preference is unchanged. '));
    const link=document.createElement('a');link.href='exam.html#redlines';link.textContent='Check the exam restrictions manually';
    notice.append(link,document.createTextNode(', or reload the complete release.'));header.after(notice);
  }
  const jump = $('.jump-toolbar');
  const serviceLookup = $('.service-lookup');
  const visibleViewport = () => {
    const viewport = window.visualViewport;
    return {width:viewport?.width || innerWidth,height:viewport?.height || innerHeight,
      left:viewport?.offsetLeft || 0,top:viewport?.offsetTop || 0};
  };
  const backTop=$('.back-top');
  if(backTop){
    const syncBackTop=()=>{backTop.hidden=scrollY<Math.min(600,innerHeight)};
    syncBackTop();window.addEventListener('scroll',syncBackTop,{passive:true});window.addEventListener('resize',syncBackTop);
  }
  const trackerTable=$('.twrap');
  if(trackerTable){
    const labelSelections=()=>trackerTable.querySelectorAll('select').forEach(select=>{
      let label=select.nextElementSibling;
      if(!label?.classList.contains('tracker-selection-label')){
        label=document.createElement('span');label.className='tracker-selection-label';label.setAttribute('aria-hidden','true');select.after(label);
      }
      label.textContent=select.selectedOptions[0]?.textContent||'';
    });
    labelSelections();
    trackerTable.addEventListener('change',labelSelections);
    if('MutationObserver' in window)new MutationObserver(labelSelections).observe($('#body'),{childList:true});
    const hint=document.createElement('p');hint.className='tracker-scroll-hint';hint.dataset.layoutUi='';
    hint.textContent='Scroll horizontally for notes and actions. Machine and IP stay visible.';
    trackerTable.before(hint);
    const syncTableHint=()=>{hint.hidden=trackerTable.scrollWidth<=trackerTable.clientWidth+1};
    syncTableHint();window.addEventListener('resize',syncTableHint);
    if('ResizeObserver' in window){const observer=new ResizeObserver(syncTableHint);observer.observe(trackerTable)}
  }
  const searchLaunch = $('.search-launch');
  if (searchLaunch) {
    searchLaunch.title = 'Search notes and commands, including closed sections';
    searchLaunch.setAttribute('aria-keyshortcuts', 'Control+K Meta+K');
  }
  const measure = () => {
    const root=document.documentElement,viewport=visibleViewport();
    root.classList.toggle('large-text',parseFloat(getComputedStyle(root).fontSize)>20);
    root.classList.toggle('visual-short',viewport.height<=500);
    for(const key of ['width','height','left','top'])root.style.setProperty(`--visual-${key}`,`${viewport[key]}px`);
    const sticky = getComputedStyle(header).position === 'sticky';
    root.style.setProperty('--nav-height', `${sticky ? header.offsetHeight : 0}px`);
    root.style.setProperty('--jump-height', `${[jump,serviceLookup].reduce((height,bar)=>height+(bar&&getComputedStyle(bar).position==='sticky'?bar.offsetHeight:0),0)}px`);
    alignCurrentTab();
  };
  window.addEventListener('storage-status-change',measure);
  if ('ResizeObserver' in window) {
    const observer = new ResizeObserver(measure);
    observer.observe(header);
    if (jump) observer.observe(jump);
    if (serviceLookup) observer.observe(serviceLookup);
  }
  window.addEventListener('resize', measure);
  measure();

  const directory = $('.site-directory');
  let viewMenu=$('.view-controls');
  // Keep menus inside the viewport even when their trigger is near an edge.
  const positionMenu=(details,panel,wide=false)=>{
    if(!details?.open||!panel)return;
    const anchor=details.querySelector(':scope>summary').getBoundingClientRect(),edge=8,gap=6,viewport=visibleViewport();
    const leftEdge=viewport.left+edge,rightEdge=viewport.left+viewport.width-edge;
    const topEdge=viewport.top+edge,bottomEdge=viewport.top+viewport.height-edge;
    const sticky=getComputedStyle(header).position==='sticky';
    const floor=sticky?Math.min(bottomEdge-44,Math.max(topEdge,header.getBoundingClientRect().bottom)):topEdge;
    let width,left;
    if(wide){
      const mast=$('.masthead'),box=mast.getBoundingClientRect(),padding=parseFloat(getComputedStyle(mast).paddingLeft);
      width=Math.min(box.width-padding*2,viewport.width-edge*2);
      left=Math.max(leftEdge,Math.min(box.left+padding,rightEdge-width));
    }else{
      width=Math.min(288,viewport.width-edge*2);left=Math.max(leftEdge,Math.min(anchor.right-width,rightEdge-width));
    }
    Object.assign(panel.style,{position:'fixed',left:left+'px',right:'auto',width:width+'px',top:'0px',maxHeight:'none',overflowY:'auto'});
    const anchorTop=Math.max(floor,Math.min(anchor.top,bottomEdge)),anchorBottom=Math.max(floor,Math.min(anchor.bottom,bottomEdge));
    const desired=Math.min(panel.scrollHeight+2,viewport.height-edge*2),below=bottomEdge-anchorBottom-gap,above=anchorTop-gap-floor;
    let top,available;
    if(below>=desired||below>=above){top=Math.max(floor,anchorBottom+gap);available=bottomEdge-top}
    else{available=Math.max(0,above);top=Math.max(floor,anchorTop-gap-Math.min(desired,available))}
    panel.style.top=top+'px';panel.style.maxHeight=Math.max(0,available)+'px';
  };
  const positionMenus=()=>{
    positionMenu(directory,directory?.querySelector('.directory-grid'),true);
    positionMenu(viewMenu,viewMenu?.querySelector('.view-menu'));
  };
  const bindMenu=details=>{
    details.addEventListener('toggle',()=>{
      if(details.open){[directory,viewMenu].filter(x=>x&&x!==details).forEach(x=>x.open=false);positionMenus()}
    });
  };
  if(directory)bindMenu(directory);
  if(viewMenu)bindMenu(viewMenu);
  else{
    const bindView=()=>{viewMenu=$('.view-controls');if(viewMenu)bindMenu(viewMenu)};
    if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',bindView,{once:true});
    else bindView();
  }
  window.addEventListener('resize',positionMenus);
  window.addEventListener('scroll',positionMenus,{passive:true});
  window.visualViewport?.addEventListener('resize',()=>{measure();positionMenus()});
  window.visualViewport?.addEventListener('scroll',()=>{measure();positionMenus()});

  // Promote the existing working controls. Keep every explanation and fallback
  // in the document, with native disclosures for optional page guidance.
  const arrangeTaskControls=()=>{
    const main=$('main'),lede=main?.querySelector(':scope>.lede');
    if(!main||!lede)return;
    const helpFor=(title,nodes)=>{
      const help=document.createElement('details');help.className='page-help task-help';help.dataset.layoutUi='';
      const summary=document.createElement('summary');summary.textContent=title;
      const body=document.createElement('div');body.className='page-help-body';
      nodes.filter(Boolean).forEach(node=>body.append(node));help.append(summary,body);return help;
    };
    const purpose=document.createElement('p');purpose.className='lede task-purpose';
    if(page==='recognize.html'){
      purpose.innerHTML='Find a candidate, then confirm its build, prerequisites and <a href="exam.html#redlines">exam restrictions</a> before use.';
      const notes=[...main.querySelectorAll(':scope>p.note')];
      const fallback=notes.find(node=>node.querySelector('a[href="recognition-static.html"]'));
      const help=helpFor('Catalog guidance and evidence prompts',[lede,main.querySelector(':scope>.callout.warn'),...notes.filter(node=>node!==fallback),$('#rx-evidence')]);
      const nodes=[purpose,$('#rx-q'),$('#rx-chips'),$('#rx-count'),fallback,help,$('.fill-bar')].filter(Boolean);
      main.querySelector(':scope>h1').after(...nodes);
    }else if(page==='cheatsheet.html'){
      purpose.textContent='Filter and tick your methodology checks. Progress saves in this browser when storage is available.';
      const notes=[...main.querySelectorAll(':scope>p.note')];
      const help=helpFor('Checklist guidance',[lede,...notes,main.querySelector(':scope>.cue-strip'),main.querySelector(':scope>.recheck-strip'),main.querySelector(':scope>.jump-toolbar'),main.querySelector(':scope>.topic-directory')]);
      main.querySelector(':scope>h1').after(purpose,main.querySelector(':scope>.bar'),$('#phase-progress'),help);
    }else if(page==='transfers.html'){
      purpose.textContent='Choose a file-transfer route by destination, direction and available channel. Verify the file and stop temporary services afterward.';
      const picker=main.querySelector(':scope>.transfer-picker');
      const help=helpFor('Transfer context and placeholder guidance',[lede]);
      picker.querySelector('#picker-title').after(picker.querySelector('.transfer-search'));
      main.querySelector(':scope>h1').after(purpose,picker,help);
    }else{
      const controls=main.querySelector(':scope>.bar')||main.querySelector(':scope>.transfer-picker');
      if(controls)lede.after(controls);
      const vars=$('.fill-bar');
      if(vars?.closest('#doc'))(controls||lede).after(vars);
    }
    measure();positionMenus();
  };
  if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',arrangeTaskControls,{once:true});
  else arrangeTaskControls();
  const GLOBAL_EXAM_KEY = 'examMode';
  const globalExamButton = $('[data-global-exam]');
  const readGlobalExam = () => {
    return examReady && window.OSCPStore.get(GLOBAL_EXAM_KEY) === '1';
  };
  const syncGlobalExam = () => {
    const on = readGlobalExam();
    if(!examReady)document.body.classList.remove('exam-mode');
    if (globalExamButton) {
      globalExamButton.disabled=!examReady;
      globalExamButton.setAttribute('aria-pressed', String(on));
      globalExamButton.textContent = !examReady ? 'OSCP mode unavailable' : on ? 'OSCP mode: on' : 'OSCP mode: off';
      globalExamButton.title = !examReady ? 'Exam classification did not load; reload the complete release.' : on ? 'Show full-reference navigation and search' : 'Prioritize exam notes in navigation and search';
    }
    const examNavigation = on && (window.StudyModes?.examNavigationFocus() ?? true);
    renderSiteNav(examNavigation);
    document.querySelectorAll('[data-home-reading]').forEach(details=>{details.open=!examNavigation});
    let studyNote=$('.study-page-note');
    if(!studyNote&&tier(page)==='study'){
      studyNote=document.createElement('p');studyNote.className='study-page-note';studyNote.dataset.layoutUi='';
      studyNote.append(document.createTextNode('Study reference · OSCP mode remains on. '));
      const back=document.createElement('a');back.href='index.html#decision-start';back.textContent='Return to exam tasks';studyNote.append(back);
      $('main > h1')?.insertAdjacentElement('afterend',studyNote);
    }
    if(studyNote)studyNote.hidden=!examNavigation;
  };
  globalExamButton?.addEventListener('click', () => {
    if(!examReady)return;
    const on = !readGlobalExam();
    if (window.__setExamMode) window.__setExamMode(on);
    else {
      window.OSCPStore.set(GLOBAL_EXAM_KEY,on?'1':'0');
      document.body.classList.toggle('exam-mode', on);
      window.dispatchEvent(new CustomEvent('exam-mode-sync', { detail: { on } }));
    }
    syncGlobalExam();
    announce(on ? 'OSCP mode enabled. Exam notes come first.' : 'Full reference enabled.');
  });
  window.addEventListener('exam-mode-sync', syncGlobalExam);
  if(!$('main[data-collapse]'))window.OSCPStore.subscribe(GLOBAL_EXAM_KEY,value=>{
    const on=examReady&&value==='1';document.body.classList.toggle('exam-mode',on);window.dispatchEvent(new CustomEvent('exam-mode-sync',{detail:{on}}));
  });
  syncGlobalExam();
  document.addEventListener('click', event => {
    if (!directory.contains(event.target)) directory.open = false;
    if(viewMenu&&(!viewMenu.contains(event.target)||event.target.closest('[data-cc]')))viewMenu.open=false;
  });
  document.addEventListener('keydown', event => {
    if (event.key === 'Escape' && directory.open) {
      directory.open = false;
      directory.querySelector('summary').focus();
    }
    if(event.key==='Escape'&&viewMenu?.open){viewMenu.open=false;viewMenu.querySelector('summary').focus()}
  });

  const topics = $('#topic-directory');
  topics?.addEventListener('toggle', () => {
    $('.topics-toggle').setAttribute('aria-expanded', String(topics.open));
  });
  $('.topics-toggle')?.addEventListener('click', event => {
    event.preventDefault();
    topics.open = !topics.open;
    if (topics.open) $('#topic-filter').focus({preventScroll:true});
  });
  function filterTopics() {
    const input = $('#topic-filter'), list = $('.topic-list'), empty = $('.topic-empty');
    if (!input || !list || !empty) return;
    const query = input.value.trim().toLowerCase();
    let found = 0;
    list.classList.toggle('filtering', Boolean(query));
    all('.topic-list li').forEach(item => {
      const id=item.querySelector('a')?.getAttribute('href')?.replace(/^#/, '');
      const aliases=id?document.getElementById(id)?.dataset.topicAliases||'':'';
      item.hidden = !(item.textContent+' '+aliases).toLowerCase().includes(query);
      if (!item.hidden && !item.classList.contains('exam-scope-hidden')) found++;
    });
    empty.textContent = 'No topics match in this view. Try Search site.';
    empty.hidden = found > 0;
  }
  $('#topic-filter')?.addEventListener('input', filterTopics);
  // Collapse applies its scope classes after broadcasting mode changes.
  // Refresh once those synchronous listeners have finished.
  ['exam-mode-sync','exam-preview-sync'].forEach(name => {
    window.addEventListener(name, () => queueMicrotask(filterTopics));
  });

  const topicList = $('.topic-list');
  const topicToggle = $('.topics-toggle');
  const preferredTopics = (site?.priorityTopics?.[page] || []).filter(id =>
    [...(topicList?.children || [])].some(item => item.querySelector('a')?.getAttribute('href') === `#${id}`));
  if (topicList && preferredTopics.length) {
    const items = [...topicList.children];
    const byId = new Map(items.map(item => [item.querySelector('a')?.getAttribute('href')?.slice(1),item]));
    preferredTopics.forEach(id => {
      const item = byId.get(id);
      item.classList.remove('topic-minor');
      item.classList.add('topic-priority');
      topicList.append(item);
    });
    items.filter(item => !item.classList.contains('topic-priority')).forEach(item => {
      item.classList.add('topic-secondary');
      topicList.append(item);
    });
    topicList.classList.add('prioritized');
  }
  if (topicList && topicToggle) {
    const total = topicList.children.length;
    const major = topicList.querySelectorAll('.topic-major').length;
    topicToggle.textContent = preferredTopics.length ? `${preferredTopics.length} checks · ${total} topics`
      : total > 35 && major ? `${major} sections · ${total} topics` : `${total} topics`;
    topicToggle.setAttribute('aria-label', `Browse ${total} topics on this page`);
    document.body.classList.add('topic-button-ready');
    const count=topics?.querySelector('summary span');if(count)count.textContent=String(total);
  }
  if (topicList && (preferredTopics.length || topicList.children.length > 35)) {
    topicList.classList.add('compact');
    const items = [...topicList.children];
    items.forEach(item => {
      const target = item.querySelector('a')?.getAttribute('href')?.replace(/^#/, '');
      const node = target ? document.getElementById(target) : null;
      if (node && /^H[34]$/.test(node.tagName) && !item.classList.contains('topic-priority')) item.classList.add('topic-minor');
    });
    const controls = document.createElement('div');
    controls.className = 'topic-controls';
    const compactLabel = preferredTopics.length ? 'Priority checks shown first' : 'Major sections shown first';
    controls.innerHTML = '<button type="button" class="btn" aria-expanded="false">Show all topics</button><span></span>';
    controls.querySelector('span').textContent = compactLabel;
    topicList.before(controls);
    controls.querySelector('button').addEventListener('click', event => {
      const expanded = topicList.classList.toggle('expanded');
      event.currentTarget.setAttribute('aria-expanded', String(expanded));
      event.currentTarget.textContent = expanded ? (preferredTopics.length ? 'Show priority checks' : 'Show sections only') : 'Show all topics';
      controls.querySelector('span').textContent = expanded ? 'All topics visible' : compactLabel;
    });
  }

  // A jump control with only its placeholder is worse than no control. Build
  // it from the page topic list (services uses this path).
  const sectionJump = $('#section-jump');
  if (sectionJump && preferredTopics.length && topicList) {
    const placeholder = document.createElement('option');
    placeholder.value = '';placeholder.textContent = 'Choose a priority check…';
    sectionJump.replaceChildren(placeholder);
    preferredTopics.forEach(id => {
      const option = document.createElement('option');
      option.value = id;
      option.textContent = [...topicList.querySelectorAll('a')].find(link => link.getAttribute('href') === `#${id}`).textContent.trim();
      sectionJump.append(option);
    });
    const more = document.createElement('option');
    more.value = 'topic-directory';more.textContent = 'All topics / filter…';
    sectionJump.append(more);
  } else if (sectionJump && sectionJump.options.length === 1 && topicList) {
    all('.topic-list a').forEach(link => {
      const id = link.getAttribute('href')?.replace(/^#/, '');
      if (!id) return;
      const option = document.createElement('option');
      option.value = id;
      option.textContent = link.textContent.trim();
      sectionJump.append(option);
    });
  }

  if (document.querySelector('pre code') && !document.querySelector('main.study-page')) {
    const legend = document.createElement('details');
    legend.className = 'command-legend';
    legend.innerHTML = `<summary>Command context &amp; placeholders</summary><div><p><strong>Templates are not ready-to-run.</strong> Replace placeholders and run each line from the context shown above its block. Bash/PowerShell use <code>$NAME</code>; Windows CMD uses <code>%NAME%</code>; tool consoles usually require literal values.</p><p><code>$IP</code>/<code>$TGT</code>/<code>$DC</code> target · <code>$LHOST</code>/<code>$LPORT</code> callback · <code>$U</code>/<code>$P</code>/<code>$DOMAIN</code>/<code>$NTHASH</code> identity · <code>$URL</code>/<code>$DOM</code> web · <code>$FILE</code>/<code>$DEST</code> paths. Define values in the shell you are using; they do not cross between Kali and the target.</p></div>`;
    const toolbar = $('.jump-toolbar') || $('#topic-directory');
    const guidance = $('.card-guidance > .page-help-body') || $('.state-routing > .page-help-body');
    if (guidance) {
      legend.open = true;
      guidance.prepend(legend);
    } else if (toolbar) {
      toolbar.insertAdjacentElement('afterend', legend);
    } else {
      // No page toolbar (e.g. exam, chains): drop the legend at the hero/content
      // boundary, before the first section — never above the page title, and
      // outside any collapsible section so it stays visible when sections fold.
      const main = $('main');
      const firstSection = main && main.querySelector(main.dataset.collapse || 'h2');
      if (firstSection) firstSection.insertAdjacentElement('beforebegin', legend);
      else if (main) main.appendChild(legend);
    }
  }

  function reveal(id, focus = true) {
    const target = document.getElementById(id);
    if (!target) return false;
    const restricted=target.closest('[data-exam-restriction="manual-review"]');
    if(document.body.dataset.studyVisibility==='exam' && restricted && !restricted.hasAttribute('data-review-preview')) {
      let notice=document.getElementById('restricted-topic-notice');
      if(!notice){notice=document.createElement('aside');notice.id='restricted-topic-notice';notice.className='callout warn';notice.tabIndex=-1;$('main').prepend(notice)}
      notice.replaceChildren();
      const text=document.createElement('p');text.textContent='This topic requires functional review and is hidden in OSCP mode. Read the restrictions before choosing a lab preview. OSCP preferences remain unchanged.';
      const policy=document.createElement('a');policy.href='oscp-tool-safety.html#matrix';policy.textContent='Review tool eligibility';
      const preview=document.createElement('button');preview.type='button';preview.className='btn';preview.textContent='Preview this lab topic';
      preview.addEventListener('click',()=>{
        for(let n=target;n;n=n.parentElement)if(n.dataset.examRestriction==='manual-review')n.dataset.reviewPreview='';
        notice.remove();reveal(id,focus);announce('Lab preview opened; review is still required. OSCP mode remains on.');
      });
      notice.append(text,policy,document.createTextNode(' '),preview);notice.scrollIntoView({block:'start'});if(focus)notice.focus();return true;
    }
    // Reveal only the selected training topic; keep the exam preference intact.
    if (readGlobalExam() && (window.StudyModes?.examNavigationFocus() ?? true) && target.closest('[data-scope="beyond-exam"]')) {
      window.__previewExamTopic?.(target);
      announce('Training topic opened. OSCP mode remains on.');
    }
    // Only reset view filters if they conceal the requested destination.
    const concealed = target.closest('.hide,.filtered-out');
    if (concealed) {
      if (localSearch) {
        localSearch.value = '';
        localSearch.dispatchEvent(new Event('input', {bubbles:true}));
      }
      ['ph','st','transferOs','transferDirection','transferChannel','transferAccess','moduleProtocol','moduleLane'].forEach(key => {
        const control = document.getElementById(key);
        if (control) {
          control.selectedIndex = 0;
          control.dispatchEvent(new Event('change', {bubbles:true}));
        }
      });
      announce('Page filters cleared to show the selected topic. Saved ticks are unchanged.');
    }
    // Clearing a filter can restore its saved collapsed layout; reveal afterward.
    if (window.__expandContaining) window.__expandContaining(target);
    for (let parent = target; parent; parent = parent.parentElement) {
      if (parent.tagName === 'DETAILS') parent.open = true;
      if (parent.matches('.mode-panel[hidden]')) {
        const button = all('[data-mode-target]').find(b => b.dataset.modeTarget === parent.id);
        if (button) button.click();
      }
    }
    if (target.hasAttribute('data-reveal-details')) {
      const disclosure = target.querySelector(':scope > details');
      if (disclosure) disclosure.open = true;
    }
    if (target.tagName === 'SUMMARY') target.parentElement.open = true;
    if (topics && !topics.contains(target)) topics.open = false;
    directory.open = false;
    measure();
    requestAnimationFrame(() => {
      target.scrollIntoView({block:'start',behavior:'instant'});
      if (focus) {
        if (!target.hasAttribute('tabindex')) {
          target.setAttribute('tabindex','-1');
          target.addEventListener('blur', () => target.removeAttribute('tabindex'), {once:true});
        }
        target.focus({preventScroll:true});
      }
    });
    return true;
  }
  function navigateHash(hash, push = true) {
    let id;
    try { id = decodeURIComponent(hash.replace(/^#/,'')); } catch { return; }
    let target = document.getElementById(id);
    if (!target && window.__ensureDynamicTarget) target = window.__ensureDynamicTarget(id);
    if (!target && page === 'cheatsheet.html') {
      target = legacyChecklistTargets.get(id);
      if (target?.id) {
        id = target.id;
        hash = `#${encodeURIComponent(id)}`;
        history.replaceState(null, '', hash);
      }
    }
    if (!target) {
      // Dynamic data may be unavailable while the ordinary local index survives.
      // Both static catalogs retain the same permanent topic identifiers.
      const fallback = page === 'recognize.html' ? 'recognition-static.html' : page === 'cheatsheet.html' ? 'checklist-static.html' : null;
      if (fallback && index.some(item => item.file === page && item.anchor === id)) {
        location.replace(`${fallback}#${encodeURIComponent(id)}`);
      }
      return;
    }
    if (push && location.hash !== hash) history.pushState(null,'',hash);
    reveal(id);
  }
  $('#section-jump')?.addEventListener('change', event => {
    if (event.target.value) navigateHash(`#${event.target.value}`);
    if (event.target.value === 'topic-directory' && topics) {
      topics.open = true;
      const showAll = topics.querySelector('.topic-controls button[aria-expanded="false"]');
      showAll?.click();
      const filter = $('#topic-filter');
      if (filter) {
        filter.value = '';filter.dispatchEvent(new Event('input',{bubbles:true}));
        requestAnimationFrame(() => filter.focus({preventScroll:true}));
      }
    }
  });
  document.addEventListener('click', event => {
    const link = event.target.closest('a[href]');
    if (!link || event.defaultPrevented || event.button !== 0 || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
    const url = new URL(link.href, location.href);
    if (url.pathname !== location.pathname || url.origin !== location.origin || !url.hash) return;
    let targetId;
    try { targetId = decodeURIComponent(url.hash.slice(1)); } catch { return; }
    if (!document.getElementById(targetId) && !index.some(item => item.file === page && item.anchor === targetId)) return;
    event.preventDefault();
    navigateHash(url.hash);
  });
  window.addEventListener('hashchange', () => navigateHash(location.hash, false));
  if (location.hash) {
    const openInitialTarget = () => requestAnimationFrame(() => navigateHash(location.hash, false));
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', openInitialTarget, {once:true});
    else openInitialTarget();
  }

  const dialog = document.createElement('dialog');
  dialog.className = 'search-dialog';
  dialog.setAttribute('aria-labelledby','site-search-title');
  dialog.innerHTML = `<div class="search-head"><div class="search-title-row"><h2 id="site-search-title">Search the reference</h2><button type="button" class="btn" data-search-close aria-label="Close search">Close ×</button></div><div class="search-controls"><input type="search" id="site-query" aria-label="Search notes, commands, and topics" aria-controls="search-results" aria-describedby="search-count" placeholder="Tool, command, port, or topic…" autocomplete="off" spellcheck="false"><select id="search-scope" aria-label="Search scope"><option value="all">Entire site</option><option value="page">This page</option></select></div><label class="search-extras"><input type="checkbox" id="search-extras" aria-label="Include study and training topics"><span class="search-extras-full">Include study and training topics</span><span class="search-extras-short" aria-hidden="true">Study/training</span></label><p class="search-hint" id="search-count" role="status" aria-live="polite"></p><button type="button" class="btn search-retry" data-search-retry hidden>Retry full-text search</button></div><div class="search-results" id="search-results" role="region" aria-label="Search results"></div>`;
  document.body.append(dialog);
  const query = $('#site-query');
  const scope = $('#search-scope');
  const studySearch = window.StudyModes?.attachSearch?.(scope);
  const extras = $('#search-extras');
  const results = $('#search-results');
  const normal = text => text.toLowerCase().normalize('NFKD');
  const aliasGroups = [
    ['ident','113'],
    ['pth','pass-the-hash','pass the hash'], ['lfi','local file inclusion','file inclusion'],
    ['rfi','remote file inclusion'], ['ssti','server-side template injection','template injection'],
    ['sqli','sql injection'], ['privesc','priv esc','privilege escalation','privelege escalation'],
    ['potato','seimpersonateprivilege','token privilege'], ['winpeas','windows enumeration'],
    ['linpeas','linux enumeration'], ['nxc','netexec','crackmapexec','cme'],
    ['mimikatz','mimikats'], ['bloodhound','blood hound'],
    ['reverse shell','rev shell','revshell'], ['file upload','upload bypass'],
    ['ntlm relay','ntlmrelayx','smb relay','authentication relay'],
    ['jdwp','java debugger','jdb','debug listener'],
    ['extra sid','extrasid','child parent trust','forest trust'],
    ['pcap','packet capture','tshark'], ['sqlite','sqlite3','database artifact'],
    ['mysqldump','mysql dump','mysql export'],
    ['tar wildcard','checkpoint-action','option injection'],
    ['openvpn','sudo hook','command hook'],
    ['unknown service','versioned service','custom service']
  ].map(group => group.map(normal));
  const withAliases = text => {
    const base = normal(text);
    const aliases = aliasGroups.filter(group => group.some(term => group.includes('ident')?tokenMatch(base,term):base.includes(term))).flat();
    return `${base} ${aliases.join(' ')}`;
  };
  function tokenMatch(text,word){return text.split(/[^a-z0-9_.+-]+/).includes(word)}
  // Merge accidental duplicate destinations while retaining every search term.
  const consolidated = new Map();
  function prepareIndex() {
    consolidated.clear();
    index.forEach(item => {
    const key = `${item.file}#${item.anchor}`;
    const existing = consolidated.get(key);
    if (existing) {
      existing.searchText += ` ${item.title} ${item.section} ${item.text}`;
    } else {
      consolidated.set(key, {...item, searchText:`${item.title} ${item.page} ${item.section} ${item.text} ${item.aliases||''}`});
    }
  });
    prepared = [...consolidated.values()].map(item => ({
      ...item, haystack:withAliases(item.searchText), titleKey:normal(item.title),
      pageKey:normal(item.page), sectionKey:normal(item.section)
    }));
  }
  let prepared = [];
  prepareIndex();
  let indexRequest = null;
  let indexState = indexReady ? 'ready' : 'idle';
  function ensureSearchIndex(force=false) {
    if(indexReady || indexRequest) return indexRequest || Promise.resolve(true);
    // A failed network request is not retried automatically on every dialog open.
    // The explicit Retry button lets offline readers recover without reloading.
    if(indexState==='failed' && !force) return Promise.resolve(false);
    indexState='loading';
    indexRequest = new Promise(resolve => {
      const script=document.createElement('script');
      script.src='search-index.js';
      script.async=true;
      script.addEventListener('load',()=>{
        if(Array.isArray(window.REFERENCE_SEARCH) && window.REFERENCE_SEARCH.length){
          index=window.REFERENCE_SEARCH;
          indexReady=true;
          indexState='ready';
          window.STUDY_BASE_INDEX_READY=true;
          window.STUDY_SEARCH_READY=true;
          prepareIndex();
        }else {
          indexState='failed';
          indexRequest=null;
          script.remove();
        }
        resolve(indexReady);
        if(dialog.open)renderSearch();
      },{once:true});
      script.addEventListener('error',()=>{
        indexState='failed';
        indexRequest=null;
        script.remove();
        resolve(false);
        if(dialog.open)renderSearch();
      },{once:true});
      document.head.append(script);
    });
    return indexRequest;
  }
  // The initial dialog uses a small source-generated preview. The 8MB full-text
  // index is fetched only after an actual query, not merely by opening Search.
  let fastRequest=null,fastReady=false;
  function ensureFastIndex(){
    if(indexReady||fastReady)return Promise.resolve(true);
    if(fastRequest)return fastRequest;
    fastRequest=new Promise(resolve=>{
      const script=document.createElement('script');script.src='search-fast-index.js';script.async=true;
      script.addEventListener('load',()=>{
        if(!indexReady&&Array.isArray(window.REFERENCE_FAST_SEARCH)&&window.REFERENCE_FAST_SEARCH.length){
          index=window.REFERENCE_FAST_SEARCH;fastReady=true;prepareIndex();if(dialog.open)renderSearch();
        }
        resolve(fastReady);
      },{once:true});
      script.addEventListener('error',()=>{resolve(false);if(query.value.trim())ensureSearchIndex();},{once:true});
      document.head.append(script);
    });return fastRequest;
  }
  let delayedFull=null;
  function planFullSearch(){clearTimeout(delayedFull);
    if(!indexReady&&query.value.trim().length>=2)delayedFull=setTimeout(()=>ensureSearchIndex(),300);
  }
  window.__loadReferenceSearch = ensureSearchIndex;
  const stopWords = new Set(['a','an','and','do','for','how','i','in','of','on','port','the','to','what','with']);
  const browseOrder = site
    ? [site.home.file, ...site.groups.flatMap(group => group.pages.map(item => item.file))]
    : ['index.html','exam.html','cheatsheet.html','tracker.html','reporting.html','enumeration.html','services.html','output.html','recognize.html','web.html','web-manual.html','tools.html','chains.html','transfers.html','privesc.html','credentials.html','pivoting.html','ad.html','nxc-modules.html','study.html','advanced.html','htb.html','references.html'];
  function highlighted(node, text, terms) {
    if (!terms.length) { node.textContent = text; return; }
    const escaped = terms.map(t => t.replace(/[.*+?^${}()|[\]\\]/g,'\\$&')).sort((a,b) => b.length-a.length);
    const pattern = new RegExp(`(${escaped.join('|')})`, 'gi');
    for (const part of text.split(pattern)) {
      if (terms.some(t => normal(part) === t)) {
        const mark = document.createElement('mark'); mark.textContent = part; node.append(mark);
      } else node.append(document.createTextNode(part));
    }
  }
  // Phase-aware ranking: nudge results toward the current page's stage of the
  // engagement. Groups map to a coarse order (recon -> web -> host exploit ->
  // AD); nearer phases score higher, so a later-stage page favours later-stage
  // results and an earlier page favours earlier ones. Non-phase groups (cards,
  // exam, study, platforms, home) stay neutral. The weight sits below any title
  // match so it reorders within a relevance band without burying exact hits.
  const PHASE_ORDER = {Enumerate:0, Web:1, Exploit:2, AD:3};
  // The initial title-only fallback often has no group metadata. Resolve the
  // current phase from the full index after it loads rather than freezing an
  // undefined phase for the remainder of the session.
  const phaseBoost = (item,currentPhase) => {
    if (currentPhase === undefined) return 0;
    const r = PHASE_ORDER[item.group];
    return r === undefined ? 0 : 6 * (1 - Math.abs(r - currentPhase) / 3);
  };
  function renderSearch() {
    const resultHadFocus=results.contains(document.activeElement);
    const retryButton=dialog.querySelector('[data-search-retry]');
    if(retryButton)retryButton.hidden=indexState!=='failed';
    const focus=readGlobalExam() && (window.StudyModes?.examNavigationFocus() ?? true);
    extras.closest('label').hidden=!focus;
    scope.options[0].textContent=focus?(extras.checked?'All notes':'Exam notes'):'Entire site';
    const term = normal(query.value.trim());
    const rawTerms = [...new Set(term.split(/\s+/).filter(Boolean))];
    const meaningful = rawTerms.filter(word => !stopWords.has(word));
    const terms = meaningful.length ? meaningful : rawTerms;
    const allowed=item=>!focus||extras.checked||(item.restriction!=='manual-review'&&item.scope!=='beyond-exam'&&(scope.value==='page'||tier(item.file,item.anchor)!=='study'));
    let matches = prepared.filter(item => (scope.value !== 'page' || item.file === page) && (scope.value !== 'study-route' || window.StudyModes?.matchesRoute(item)) &&
      allowed(item));
    if (terms.length) {
      const currentPhase = PHASE_ORDER[(prepared.find(entry => entry.file === page) || {}).group];
      // Very short words and bare numbers (ports, hashcat modes) must match a whole token: 'ai' or '88' as substrings hit 'main' or '1883'.
      matches = matches.filter(item => terms.every(word => (['ident','113'].includes(word)||word.length<=2||/^\d+$/.test(word))?tokenMatch(item.haystack,word):item.haystack.includes(word)));
      const filesWithDirectHits = new Set(matches.filter(item => item.anchor !== 'main-content').map(item => item.file));
      matches = matches.filter(item => item.anchor !== 'main-content' || !filesWithDirectHits.has(item.file) || item.titleKey.includes(term));
      const score = item =>
        (['ident','113'].includes(term)&&tokenMatch(item.titleKey,'ident')?150:0)
        + (item.titleKey === term ? 100 : 0)
        + (item.titleKey.includes(term) ? 40 : 0)
        + (item.pageKey === term ? 28 : item.pageKey.includes(term) ? 10 : 0)
        + (item.sectionKey === term ? 18 : item.sectionKey.includes(term) ? 6 : 0)
        + terms.filter(t => tokenMatch(item.titleKey,t)).length * 20
        + (item.anchor !== 'main-content' ? 2 : (item.titleKey.includes(term) ? 5 : 0))
        + (item.file === page ? 1 : 0)
        + (focus&&tier(item.file,item.anchor)==='primary'?15:0) + phaseBoost(item,currentPhase);
      matches.sort((a,b) => score(b)-score(a));
    } else {
      matches = matches.filter(item => scope.value === 'page' || item.anchor === 'main-content');
      if(focus&&!extras.checked&&scope.value!=='page')matches=matches.filter(item=>tier(item.file)==='primary');
      if (scope.value !== 'page') {
        matches.sort((a,b) => {
          if (a.file === page && b.file !== page) return -1;
          if (b.file === page && a.file !== page) return 1;
          return browseOrder.indexOf(a.file) - browseOrder.indexOf(b.file);
        });
      }
    }
    // Hand-authored task shortcuts, resolved against the ordinary local index.
    // They are navigation aids, not generated advice or tool execution.
    const route=scope.value==='page'?null:focus?reading?.searchRoutes[term]:window.StudyModes?.taskShortcut?.(term);
    const policyQuery=focus&&['ntlmrelayx','ntlm relay','library-ms','.lnk','lnk','client-side','slinky','responder'].includes(term);
    const policyTask=policyQuery&&scope.value!=='page'?prepared.find(item=>item.file==='oscp-tool-safety.html'&&item.anchor==='matrix'&&allowed(item)):null;
    const task=policyTask||(route?prepared.find(item=>`${item.file}#${item.anchor}`===route&&allowed(item)&&(scope.value!=='study-route'||window.StudyModes?.matchesRoute(item))):null);
    if(task){matches=matches.filter(item=>item!==task);matches.unshift(task)}
    // Shared navigation callouts can appear on many pages. Keep the highest-ranked
    // result for identical content, while retaining distinct policy/scope variants.
    const contentKeys = new Set();
    matches = matches.filter(item => {
      const body = normal(item.text).replace(/\s+/g,' ').trim();
      if(body.length < 80) return true;
      const key = [body,item.scope||'',item.restriction||'',item.contentStatus||''].join('\u0001');
      if(contentKeys.has(key)) return false;
      contentKeys.add(key);return true;
    });
    const shown = matches.slice(0,60);
    const modeHint=focus?(extras.checked?'OSCP mode · study/training included. ':'OSCP mode · exam notes first. '):'';
    $('#search-count').textContent = (indexReady?'':indexState==='loading'?'Loading full-text search; page titles available now. ':indexState==='failed'?'Full-text index unavailable. Searching page titles only. ':'Page-title search available. ')+modeHint+(terms.length ? `${matches.length} matching ${indexReady?'topics':'page titles'}${matches.length>60 ? ' · first 60 shown; add a word to narrow' : ''}. ↓ selects a result; Esc closes.` : (scope.value === 'page' ? (indexReady?'Browse this page’s topics, or type to narrow them.':'Open this page and use browser Find.') : (indexReady?'Choose a page, or search inside closed sections.':'Choose a page below; reload the complete release to restore full-text search.')));
    studySearch?.update(matches.length,focus);
    const fragment = document.createDocumentFragment();
    for (const item of shown) {
      const anchor = document.createElement('a');
      anchor.className = 'search-result'; anchor.href = `${item.file}#${item.anchor}`;
      const review=focus&&item.restriction==='manual-review';
      if(review){anchor.href=item.policy||'oscp-tool-safety.html#matrix';anchor.dataset.policyRedirect='';}
      if(!review&&item.contentStatus==='historical'&&item.currentRoute)anchor.href=item.currentRoute;
      if(item===task)anchor.dataset.taskShortcut='';
      const crumb = document.createElement('small'); crumb.textContent = `${item.group} / ${item.page}${item.scope === 'beyond-exam' ? ' / Training/review' : tier(item.file,item.anchor)==='study'?' / Study':tier(item.file)==='support'?' / Extra explanation':''}`;
      if(item===task)crumb.textContent='Task shortcut · '+crumb.textContent;
      const title = document.createElement('strong'); highlighted(title,item.title,terms);
      const snippet = document.createElement('p');
      let text = item.text;
      if(review){crumb.textContent+=' / Functional review required';text='This lab technique is hidden in OSCP mode. Open the visible tool policy before choosing a deliberate lab preview.';}
      if(normal(text).startsWith(normal(item.title)))text=text.slice(item.title.length).trim();
      if (terms.length) {
        // Show the earliest relevant part of a matched command/snippet rather
        // than always using the first word (which may occur only in the title).
        const lowerText = normal(text);
        const offsets = terms.map(word => lowerText.indexOf(word)).filter(pos => pos >= 0);
        const position = offsets.length ? Math.min(...offsets) : -1;
        if (position > 65) text = '…'+text.slice(position-65);
      }
      if (text.length > 200) text = text.slice(0,200)+'…';
      if(item.contentStatus==='historical'){
        crumb.textContent+=' / Historical reference';
        if(!review)text='Correction: '+(item.correction||'Use the current procedure before following the retained example.');
      }
      highlighted(snippet,text,terms);
      anchor.append(crumb,title,snippet);
      anchor.addEventListener('click', event => {
        if (event.button || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
        dialog.close();
      });
      fragment.append(anchor);
    }
    if (!shown.length) {
      const empty = document.createElement('p'); empty.className = 'search-empty';
      empty.textContent = !indexReady?'No matching page titles. This does not establish that the reference lacks this topic. Use All pages and browser Find, or reload the complete release.':focus&&!extras.checked?'No matching exam notes. Try fewer words or include study and training topics.':'No matching topics. Try fewer words, a tool name, a port number, or Entire site.';
      fragment.append(empty);
    }
    results.replaceChildren(fragment);
    results.scrollTop = 0;
    if(resultHadFocus && dialog.open)query.focus({preventScroll:true});
  }
  window.__studyRenderSearch = renderSearch;
  function openSearch() {
    directory.open = false;
    if(viewMenu)viewMenu.open=false;
    scope.value = 'all';
    extras.checked = false;
    renderSearch();
    dialog.showModal(); query.focus(); query.select();
    ensureFastIndex().then(()=>planFullSearch());
  }
  all('[data-open-search]').forEach(button => {
    button.hidden = false;
    button.addEventListener('click', openSearch);
  });
  $('[data-search-close]').addEventListener('click', () => dialog.close());
  dialog.querySelector('[data-search-retry]').addEventListener('click',()=>{
    ensureSearchIndex(true);
    renderSearch();
  });
  query.addEventListener('input',()=>{renderSearch();ensureFastIndex().then(()=>planFullSearch());});
  scope.addEventListener('change',renderSearch);
  extras.addEventListener('change',renderSearch);
  window.addEventListener('exam-mode-sync',()=>{extras.checked=false;if(dialog.open)renderSearch()});
  dialog.addEventListener('click', event => {
    if(event.target!==dialog)return;
    const box=dialog.getBoundingClientRect();
    if(event.clientX<box.left||event.clientX>box.right||event.clientY<box.top||event.clientY>box.bottom)dialog.close();
  });
  dialog.addEventListener('keydown', event => {
    if(event.isComposing)return;
    if(event.key==='Escape'){event.preventDefault();dialog.close();return}
    if(event.key==='Tab'){
      const fields=[...dialog.querySelectorAll('button,input,select,a[href]')].filter(node=>!node.disabled&&node.getClientRects().length&&getComputedStyle(node).visibility!=='hidden');
      const first=fields[0],last=fields.at(-1);
      if(first&&(!fields.includes(document.activeElement)||(event.shiftKey?document.activeElement===first:document.activeElement===last))){
        event.preventDefault();(event.shiftKey?last:first).focus();
      }
      return;
    }
    const links = [...results.querySelectorAll('a')];
    const active = links.indexOf(document.activeElement);
    if (event.key === 'ArrowDown' && document.activeElement !== scope && links.length) {
      event.preventDefault(); links[Math.min(active+1,links.length-1)].focus();
    } else if (event.key === 'ArrowUp' && active >= 0) {
      event.preventDefault(); if (active === 0) query.focus(); else links[active-1].focus();
    } else if (event.key === 'Enter' && document.activeElement === query && links.length) {
      event.preventDefault(); links[0].click();
    }
  });
  document.addEventListener('keydown', event => {
    if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'k') {
      if(event.isComposing)return;
      event.preventDefault(); if (dialog.open) dialog.close(); else openSearch();
    }
  });
  const restoreManualCopy=()=>{
    if(document.querySelector('#list .loading-fallback')){
      const loading=document.querySelector('#list .loading-fallback');
      if(loading.firstChild?.nodeType===Node.TEXT_NODE)loading.firstChild.textContent='Checklist unavailable. ';
      document.querySelectorAll('#q,#ph,#st,#clr,#undo-clr').forEach(control=>control.disabled=true);
      const tally=document.querySelector('#tal');if(tally)tally.textContent='Checklist unavailable · open the complete static checklist.';
    }
    if($('#rx-out')&&typeof window.__ensureDynamicTarget!=='function'){
      const loading=document.querySelector('#rx-out .loading-fallback');
      if(loading?.firstChild?.nodeType===Node.TEXT_NODE)loading.firstChild.textContent='Catalog unavailable. ';
      all('#rx-q,#rx-chips button,#rx-evidence button').forEach(control=>control.disabled=true);
      $('#rx-count').textContent='Catalog unavailable · open the complete static catalog below.';
    }
    if(trackerTable&&$('#body > tr > td[colspan="10"]')){
      all('.controls button,.controls input,#examMode,#trainMode,#adpts,#adVerified').forEach(control=>control.disabled=true);
      $('#trackerStatus').textContent='Tracker unavailable. Use the manual notes template below; no score has been calculated.';
    }
    if(typeof window.__copyText==='function')return;
    window.__copyText=async(value,button,container)=>{
      const mount=container||button.parentElement;
      let field=mount.querySelector('.copy-fallback');
      if(!field){field=document.createElement('textarea');field.className='copy-fallback';field.readOnly=true;field.setAttribute('aria-label','Exact copy text; copy manually');mount.append(field);}
      let note=mount.querySelector('.copy-manual-note');
      if(!note){note=document.createElement('p');note.className='note copy-manual-note';note.style.whiteSpace='normal';note.setAttribute('role','status');field.before(note);}
      note.textContent='Copy support did not load. Select and copy the exact text in the field below.';
      field.value=value;field.hidden=false;field.focus();field.select();
    };
    all('pre > button.copy').forEach(button=>{
      const historical=button.closest('[data-content-status="historical"]');
      button.type='button';button.textContent=historical?'Select correction':'Select block';button.setAttribute('aria-label',historical?'Select the correction and current procedure link':'Select the complete command block for manual copying');
      button.addEventListener('click',()=>{
        const pre=button.closest('pre'),raw=pre.querySelector('code').textContent;
        const value=historical?['Historical reference: '+(historical.dataset.correction||'Use the current procedure.'),'Current procedure: '+(historical.dataset.currentRoute||'see the surrounding section'),'The original example remains on the page for inspection.'].join('\n'):window.__fillApply?window.__fillApply(raw,{shell:pre.dataset.copyShell,mixed:pre.dataset.copyKind==='mixed',sketch:pre.dataset.copyKind==='sketch'}):raw;
        window.__copyText(value,button,pre);
      });
    });
  };
  if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',restoreManualCopy,{once:true});
  else restoreManualCopy();
  window.__referenceNavigationReady=true;
})();
