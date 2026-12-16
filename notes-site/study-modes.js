/* Study navigation is independent of the original examMode preference. */
(() => {
  'use strict';
  const catalog=window.STUDY_REGISTRY,core=window.StudyCore,store=window.OSCPStore;
  const select=document.getElementById('study-mode-select'),apply=document.getElementById('study-mode-apply'),status=document.getElementById('study-mode-status');
  const fallback=()=>{document.body.dataset.studyVisibility='full';window.StudyModes={ready:false,active:'all',examNavigationFocus:()=>false,tier:()=>null,searchBonus:()=>0,matchesRoute:()=>true,fallbackSearchEntries:()=>[]};if(status)status.textContent='Study controls did not load. Showing the full reference; open the static Study routes page. Saved OSCP preferences are unchanged.';};
  if(!catalog||!core||!store||!select||!apply||!status){fallback();return;}
  if(catalog.schema_version!==1||!Array.isArray(catalog.modes)||catalog.modes.length!==8||new Set(catalog.modes.map(m=>m?.value)).size!==8||catalog.modes.some(m=>!m||!core.modes.includes(m.value)||typeof m.label!=='string'||typeof m.destination!=='string'||!Array.isArray(m.modules)||m.modules.some(v=>!v||typeof v.id!=='string'||typeof v.anchor!=='string'))||!Array.isArray(catalog.learning_units)||catalog.learning_units.some(u=>!u||typeof u.id!=='string'||typeof u.file!=='string'||!Array.isArray(u.modes))||!Array.isArray(catalog.mappings)||catalog.mappings.some(m=>!m||!core.modes.includes(m.mode)||typeof m.topic!=='string')) {
    fallback();return;
  }
  if(catalog.support_pages!==undefined&&(!Array.isArray(catalog.support_pages)||catalog.support_pages.some(p=>!p||typeof p.file!=='string'||typeof p.title!=='string'||!Array.isArray(p.modes)||p.modes.some(m=>!core.modes.includes(m))))){fallback();return;}
  const KEY='studyModes.v1.preference';
  const file=location.pathname.split('/').pop()||'index.html';
  const params=new URLSearchParams(location.search);
  const resolved=core.resolve({file,query:params.has('study')?params.get('study'):null,saved:store.get(KEY),legacy:store.get('examMode')});
  const active=resolved.mode;
  const mode=catalog.modes.find(m=>m.value===active);
  let pending=null,exportAttempted=false;
  const announce=message=>{status.textContent=message;};
  function contextLabel(){
    const paused=store.get('examMode')==='1'&&!['pen200','all'].includes(active);
    return mode.label+' · '+mode.curriculum_status+'. '+(paused?'Saved OSCP focus is on; this study choice shows the full reference. Select OSCP / PEN-200 to use that focus. ':'')+resolved.warnings.join(' ');
  }
  // OSCP mode applies under All content too; only another certification track pauses it.
  function examNavigationFocus(){return active==='pen200'||active==='all';}
  // Safety gate is informational, not an approval to run any listed tool.
  function updateOSCPWarning(){
    const needsWarning=active==='pen200'||(active==='all'&&store.get('examMode')==='1');
    let warning=document.getElementById('oscp-tool-policy-warning');
    if(!warning&&needsWarning){
      warning=document.createElement('details');
      warning.id='oscp-tool-policy-warning';
      warning.className='oscp-safety-banner';
      warning.setAttribute('aria-label','OSCP exam safety and command correctness');
      const title=document.createElement('summary');
      title.textContent='OSCP tool rules';
      const body=document.createElement('div');
      body.className='utility-body';
      const strong=document.createElement('strong');
      strong.textContent='OSCP safety gate · ';
      const summary=document.createElement('span');
      summary.textContent='Tool names do not grant permission. Verify exact flags, modules, spoofing/automation restrictions, and Metasploit one-target limits. ';
      const link=document.createElement('a');
      link.href='oscp-tool-safety.html?study=pen200';
      link.textContent='Review tool eligibility and command prerequisites';
      body.append(strong,summary,link);
      warning.append(title,body);
      const header=document.querySelector('header.site-header');
      const utilities=document.querySelector('.reference-utilities');
      if(utilities)utilities.prepend(warning);
      else if(header)header.insertAdjacentElement('afterend',warning);
      else document.body.prepend(warning);
    }
    if(warning)warning.hidden=!needsWarning;
  }
  function updateVisibility(){
    document.body.dataset.studyMode=active;
    updateOSCPWarning();
    document.body.dataset.studyVisibility=examNavigationFocus()&&store.get('examMode')==='1'?'exam':'full';
    document.querySelectorAll('.study-compatibility[data-study-modes]').forEach(node=>{
      node.hidden=active!=='all'&&!node.dataset.studyModes.split(' ').includes(active);
      node.querySelectorAll('[data-study-tag]').forEach(row=>row.hidden=active!=='all'&&row.dataset.studyTag!==active);
    });
  }
  updateVisibility();select.value=active;select.disabled=false;apply.disabled=false;announce(contextLabel());
  const carryContext=()=>document.querySelectorAll('.site-header a[href], .study-bar a[href], main.study-page a[href]').forEach(link=>{
    try{link.href=core.contextualLink(link.getAttribute('href'),location.href,active);}catch{}
  });
  carryContext();
  // Header links are rebuilt by the original navigation after this bootstrap.
  if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',carryContext,{once:true});
  else window.addEventListener('load',carryContext,{once:true});
  window.addEventListener('exam-mode-sync',()=>{updateVisibility();if(!pending)announce(contextLabel())});
  store.subscribe(KEY,value=>{
    if(value!==active)announce('Another tab changed its study preference. This page stays in '+mode.label+'; Apply explicitly to change it.');
  });
  function destination(value){
    const target=catalog.modes.find(m=>m.value===value);
    if(!target)throw new Error('Unknown study destination.');
    const url=new URL(target.destination,location.href);
    const destinationKeys=new Set(url.searchParams.keys());
    for(const [key,value] of params)if(!['study','module'].includes(key)&&!destinationKeys.has(key))url.searchParams.append(key,value);
    if(!url.hash&&location.hash)url.hash=location.hash;
    const requested=params.get('module');
    if(requested&&target.modules.some(m=>m.id===requested||m.anchor===requested))url.searchParams.set('module',requested);
    return url;
  }
  const actions=document.getElementById('study-save-actions');
  function blocked(url){
    pending=url;exportAttempted=false;actions.hidden=false;
    document.getElementById('study-switch-continue').disabled=true;
    const legacy=document.body.classList.contains('saving-attention');
    document.getElementById('study-switch-export').textContent=legacy?'Export browser recovery (may include credentials)':'Export study recovery';
    announce('Saving needs attention. Your current edits remain on this page. Export recovery before leaving, or stay here.');
  }
  apply.addEventListener('click',()=>{
    try {
      const url=destination(select.value);
      const focused=document.activeElement;
      // The Apply click already blurs an edited field; explicitly commit any remaining legacy editor.
      if(focused&&focused!==select&&focused!==apply&&focused.matches('input,textarea,[contenteditable="true"]')) {
        focused.dispatchEvent(new Event('change',{bubbles:true}));focused.blur();
      }
      const saved=window.StudyProgress?.flushDraft?.()??true;
      if(!saved||document.body.classList.contains('saving-attention')){blocked(url);return;}
      const preferenceSaved=store.set(KEY,select.value);
      if(!preferenceSaved){blocked(url);return;}
      location.assign(url.href);
    } catch(error){announce('Study navigation is unavailable. Use the static Study routes link. '+error.message);}
  });
  document.getElementById('study-switch-cancel').addEventListener('click',()=>{pending=null;actions.hidden=true;select.value=active;announce('Stayed on this page. Current edits remain available.');});
  document.getElementById('study-switch-export').addEventListener('click',()=>{
    try{
      if(document.body.classList.contains('saving-attention'))store.download();
      else if(window.StudyProgress)window.StudyProgress.exportData();
      else throw new Error('Study export did not load; copy the current draft manually.');
      exportAttempted=true;document.getElementById('study-switch-continue').disabled=false;
      announce('Recovery download requested. Check that you have the file before choosing Continue, or stay here.');
    }catch(error){announce(error.message);}
  });
  document.getElementById('study-switch-continue').addEventListener('click',()=>{
    if(pending&&exportAttempted){window.StudyProgress?.permitLeave?.();location.assign(pending.href);}
  });
  const knownNew=catalog.learning_units.map(u=>u.file).concat(['study-hub.html','study-status.html','study-technical-reference.html','study-cissp-notes.html'],(catalog.support_pages||[]).map(p=>p.file),catalog.modes.filter(m=>!['all','pen200'].includes(m.value)).map(m=>m.route));
  function matchesRoute(item){
    if(active==='all')return true;
    if(item.file===mode.route)return true;
    const support=(catalog.support_pages||[]).find(p=>p.file===item.file);
    if(support)return support.modes.includes(active);
    if(active==='pen200')return item.scope!=='beyond-exam'&&!knownNew.includes(item.file);
    const unit=catalog.learning_units.find(u=>u.file===item.file);
    if(unit)return unit.modes.includes(active);
    return catalog.mappings.some(m=>m.mode===active&&m.topic.split('#')[0]===item.file&&(item.anchor==='main-content'||m.topic===item.file+'#'+item.anchor));
  }
  function attachSearch(scope){
    const option=document.createElement('option');option.value='study-route';option.textContent='This study route only';option.disabled=active==='all';scope.append(option);
    const note=document.createElement('div');note.className='study-search-status';note.setAttribute('role','status');
    const text=document.createElement('span'),escape=document.createElement('button');escape.type='button';escape.className='btn';escape.textContent='Search the full reference';
    escape.addEventListener('click',()=>{scope.value='all';const extras=document.getElementById('search-extras');if(extras)extras.checked=true;window.__studyRenderSearch?.();});
    note.append(text,escape);scope.closest('.search-head').append(note);
    return {update(count,focus){
      if(scope.value==='study-route'&&active==='all')scope.value='all';
      const limited=scope.value==='study-route';
      text.textContent=(limited?mode.label+' route only · '+count+' matching topics. Compatibility mapping is partial. ':scope.value==='page'?'This page only. ':focus?'OSCP search scope shown above. ':'Full reference by default. ')+(!window.STUDY_SEARCH_READY?'New study index unavailable; original search and static routes remain available. ':'');
      escape.hidden=!limited&&!focus;
    }};
  }
  const taskRoutes={
    'accepted login command denied':'workflow-credential-validation.html#use-now',
    'login accepted action denied':'workflow-credential-validation.html#use-now',
    'identity mismatch':'workflow-credential-validation.html#use-now',
    'pcap empty filter':'workflow-packet-investigation.html#use-now',
    'packets no syn':'workflow-packet-investigation.html#use-now',
    'risk owner decision':'workflow-security-decision.html#use-now',
    'password candidates exhausted':'workflow-password-recovery.html#use-now',
    'hash recovered login':'workflow-password-recovery.html#use-now',
    'joiner mover leaver':'workflow-identity-governance.html#use-now',
    'rto rpo restore':'workflow-operations-recovery.html#use-now',
    'script timeout missing tool':'workflow-robust-scripting.html#use-now',
    'fuzz crash replay minimize':'workflow-source-fuzzing.html#use-now',
    'crash not execution control':'workflow-linux-runtime-triage.html#use-now'
  };
  const module=params.get('module');
  if(module){
    const match=mode.modules.find(m=>m.id===module||m.anchor===module);
    const node=document.getElementById('study-resume-status');
    if(node){
      node.replaceChildren();
      if(match){const link=document.createElement('a');link.href='#'+match.anchor;link.textContent='Continue at '+match.id+': '+match.title;node.append(link);}
      else node.textContent='Unknown module. The route starts here; choose a published unit or a planned module below.';
    }
  }
  if(location.protocol==='file:')announce(contextLabel()+' File reading is available; export study records before changing browser/origin because file-URL saving varies.');
  window.StudyModes={ready:true,active,examNavigationFocus,matchesRoute,attachSearch,
    tier:(file)=>file==='oscp-tool-safety.html'&&examNavigationFocus()?'primary':knownNew.includes(file)?'study':null,
    searchBonus:item=>active!=='all'&&matchesRoute(item)?3:0,
    taskShortcut:term=>Object.hasOwn(taskRoutes,term)?taskRoutes[term]:null,
    fallbackSearchEntries:()=>knownNew.map(file=>({file,anchor:'main-content',page:catalog.learning_units.find(u=>u.file===file)?.title||(catalog.support_pages||[]).find(p=>p.file===file)?.title||catalog.modes.find(m=>m.route===file)?.label||file,title:catalog.learning_units.find(u=>u.file===file)?.title||(catalog.support_pages||[]).find(p=>p.file===file)?.title||catalog.modes.find(m=>m.route===file)?.label||file,section:'Study page',group:'Study',scope:'beyond-exam',text:'Page-title search only. Open this page and use browser Find.'}))};
})();
