/* Keep a partial asset failure usable without touching unread saved data. */
(() => {
  if (typeof window.OSCPStore?.get === 'function') return;
  const values = new Map(), recovery = new Map();
  const banner = document.createElement('aside');
  banner.className = 'storage-warning'; banner.dataset.layoutUi = '';
  banner.setAttribute('role', 'status'); banner.setAttribute('aria-live', 'polite');
  const message = document.createElement('span');
  message.textContent = 'Saving support did not load. Changes stay only in this page; existing saved browser data has not been read or changed. Reload the complete release to restore saving, or export this page’s edits before leaving.';
  const download = () => {
    const snapshot = {version:1, values:Object.fromEntries(values), recovery:Object.fromEntries(recovery)};
    const link = document.createElement('a');
    const url = URL.createObjectURL(new Blob([JSON.stringify(snapshot,null,2)], {type:'application/json'}));
    link.href=url; link.download='oscp-browser-state-backup.json'; link.click();
    setTimeout(() => URL.revokeObjectURL(url),1000);
  };
  const button = document.createElement('button'); button.type='button'; button.className='btn';
  button.textContent='Export recovery backup (includes credentials)';
  button.addEventListener('click',download); banner.append(message,button);
  const warn=()=>{if(window.OSCPStore!==temporary)return;document.body.prepend(banner);document.body.classList.add('saving-attention');window.dispatchEvent(new Event('storage-status-change'));};
  document.addEventListener('DOMContentLoaded',warn,{once:true});
  const get = (key,fallback=null) => values.has(key) && values.get(key)!==null ? values.get(key) : fallback;
  const report = (key,value) => {if(value!==null && value!==undefined)recovery.set(key,String(value));};
  const temporary = window.OSCPStore = {
    get,
    set:(key,value) => {values.set(key,String(value));return false;},
    remove:key => {values.set(key,null);return false;},
    json:(key,fallback,valid=()=>true) => {
      const raw=get(key); if(raw===null)return fallback;
      try {const value=JSON.parse(raw);if(valid(value))return value;} catch {}
      report(key,raw);return fallback;
    },
    report, download, subscribe:() => () => {}
  };
})();
/* Independent recovery: no navigation, scope, catalog or copy dependency.
   Existing scope/navigation guards remain a second route if this file is missing. */
(() => {
  'use strict';
  const all=selector=>[...document.querySelectorAll(selector)];
  const notice=(key,message,anchor)=>{
    if(document.querySelector(`[data-recovery="${key}"]`))return;
    const node=document.createElement('aside');node.className='script-fallback wrap';
    if(key==='transfers'||key==='panels')node.classList.add('loading-fallback','controls-fallback');
    node.dataset.layoutUi='';node.dataset.recovery=key;node.setAttribute('role','status');node.textContent=message;
    (anchor||document.querySelector('.site-header'))?.after(node);
  };
  window.__recoverReference=()=>{
    if(window.__referenceRecoveryComplete)return;
    window.__referenceRecoveryComplete=true;
    const navigationReady=window.__referenceNavigationReady || (typeof window.__navAnnounce==='function' && document.querySelector('.search-dialog'));
    if(!navigationReady){
      document.body.classList.add('static-fallback');
      all('[data-open-search],.jump-toolbar').forEach(node=>{node.hidden=true;node.style.display='none'});
      // Without enhanced jumps, leave every destination in the native reading view.
      all('#q,#ph,#st,#topic-filter,#transferOs,#transferDirection,#transferChannel,#transferAccess,#moduleProtocol,#moduleLane').forEach(control=>{
        if(control.matches('select'))control.selectedIndex=0;else control.value='';
        control.dispatchEvent(new Event(control.matches('select')?'change':'input',{bubbles:true}));control.disabled=true;
      });
      const catalogQuery=document.querySelector('#rx-q');
      if(catalogQuery){catalogQuery.value='';catalogQuery.dispatchEvent(new Event('input',{bubbles:true}));catalogQuery.disabled=true;}
      all('#rx-chips button').find(button=>button.dataset.c==='all')?.click();
      all('#rx-chips button').forEach(button=>button.disabled=true);
      const back=document.querySelector('.back-top');
      if(back)Object.assign(back.style,{position:'static',display:'block',width:'max-content',margin:'1rem'});
      if(window.__setExamMode)window.__setExamMode(false,false);
      else{document.body.classList.remove('exam-mode');window.dispatchEvent(new CustomEvent('exam-mode-sync',{detail:{on:false}}))}
      window.__expandAllReading?.();
      all('[data-global-exam],[data-cc="exam"]').forEach(mode=>{mode.disabled=true;mode.textContent='OSCP mode unavailable';mode.setAttribute('aria-pressed','false')});
      notice('navigation','Navigation enhancements did not load. All notes remain readable through All pages, native topic links and browser Find. Search and page filters are unavailable; the saved OSCP preference is unchanged. Reload the complete release to restore these controls.');
    }
    let controlsReady=Boolean(window.__referenceControlsReady);
    try{controlsReady ||= typeof modeButtons!=='undefined' && Array.isArray(modeButtons)}catch{}
    if(!controlsReady){
      const picker=document.querySelector('.transfer-picker');
      if(picker){picker.querySelectorAll('input,select,button').forEach(control=>control.disabled=true);notice('transfers','Transfer filters did not load. Use the complete methods below, topic links and browser Find.',picker)}
      const switches=all('[data-mode-target]');
      if(switches.length){switches.forEach(control=>control.disabled=true);all('.mode-panel').forEach(panel=>panel.hidden=false);notice('panels','View controls did not load. Both content panels remain readable below.',switches[0].closest('.mode-switch'))}
    }
    if(document.querySelector('#list .loading-fallback')){
      const loading=document.querySelector('#list .loading-fallback');
      if(loading.firstChild?.nodeType===Node.TEXT_NODE)loading.firstChild.textContent='Checklist unavailable. ';
      document.querySelectorAll('#q,#ph,#st,#clr,#undo-clr').forEach(control=>control.disabled=true);
      const tally=document.querySelector('#tal');if(tally)tally.textContent='Checklist unavailable · open the complete static checklist.';
    }
    if(document.querySelector('#rx-out')&&typeof window.__ensureDynamicTarget!=='function'){
      const loading=document.querySelector('#rx-out .loading-fallback');
      if(loading?.firstChild?.nodeType===Node.TEXT_NODE)loading.firstChild.textContent='Catalog unavailable. ';
      all('#rx-q,#rx-chips button,#rx-evidence button').forEach(control=>control.disabled=true);
      document.querySelector('#rx-count').textContent='Catalog unavailable · open the complete static catalog below.';
    }
    if(document.querySelector('.twrap')&&document.querySelector('#body > tr > td[colspan="10"]')){
      all('.controls button,.controls input,#examMode,#trainMode,#adpts,#adVerified').forEach(control=>control.disabled=true);
      document.querySelector('#trackerStatus').textContent='Tracker unavailable. Use the manual notes template below; no score has been calculated.';
    }
    if(typeof window.__copyText==='function')return;
    window.__copyText=async(value,button,container)=>{
      const mount=container||button.parentElement;
      let field=mount.querySelector('.copy-fallback');
      if(!field){field=document.createElement('textarea');field.className='copy-fallback';field.readOnly=true;field.setAttribute('aria-label','Exact copy text; copy manually');mount.append(field)}
      let note=mount.querySelector('.copy-manual-note');
      if(!note){note=document.createElement('p');note.className='note copy-manual-note';note.style.whiteSpace='normal';note.setAttribute('role','status');field.before(note)}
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
  const nativeHash=()=>{
    if(window.__referenceNavigationReady || (typeof window.__navAnnounce==='function' && document.querySelector('.search-dialog')))return;
    let id;try{id=decodeURIComponent(location.hash.slice(1))}catch{return}
    if(!id)return;
    const target=document.getElementById(id);
    if(target){
      for(let parent=target;parent;parent=parent.parentElement)if(parent.tagName==='DETAILS')parent.open=true;
      target.scrollIntoView({block:'start'});return;
    }
    const page=location.pathname.split('/').pop();
    const fallback=page==='recognize.html'?'recognition-static.html':page==='cheatsheet.html'?'checklist-static.html':null;
    if(fallback&&window.REFERENCE_SEARCH?.some(item=>item.file===page&&item.anchor===id))location.replace(fallback+'#'+encodeURIComponent(id));
  };
  document.addEventListener('DOMContentLoaded',()=>{window.__recoverReference();nativeHash()},{once:true});
  window.addEventListener('hashchange',nativeHash);

})();
