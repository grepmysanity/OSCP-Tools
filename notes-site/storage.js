/* Local persistence with visible failure and recovery feedback. No network. */
(() => {
  'use strict';
  const values = new Map(), persisted = new Map(), issues = new Map(), recovery = new Map(), listeners = new Map(), conflicts = new Set();
  let banner, message, button;
  function download() {
    const snapshot = {version:1, values:Object.fromEntries(values), recovery:Object.fromEntries(recovery)};
    const link = document.createElement('a');
    const url = URL.createObjectURL(new Blob([JSON.stringify(snapshot,null,2)], {type:'application/json'}));
    link.href=url; link.download='oscp-browser-state-backup.json'; link.click();
    setTimeout(() => URL.revokeObjectURL(url),1000);
  }
  function show() {
    if (!document.body) return;
    if (!banner) {
      banner=document.createElement('aside');
      banner.className='storage-warning'; banner.dataset.layoutUi='';
      banner.setAttribute('role','status'); banner.setAttribute('aria-live','polite');
      message=document.createElement('span');
      button=document.createElement('button'); button.type='button'; button.className='btn';
      button.textContent='Export recovery backup (includes credentials)';
      button.addEventListener('click',download);
      banner.append(message,button); document.body.prepend(banner);
    }
    banner.hidden=issues.size===0;
    const changed=document.body.classList.contains('saving-attention')!==(issues.size>0);
    document.body.classList.toggle('saving-attention',issues.size>0);
    if(changed)window.dispatchEvent(new Event('storage-status-change'));
    if (issues.size) message.textContent='Browser saving needs attention. '+[...new Set(issues.values())].join(' ')+' Keep this page open or export a backup.';
  }
  function report(key,value,reason) {
    issues.set(key,reason);
    if (value!==null && value!==undefined) {
      recovery.set(key,String(value));
      try { localStorage.setItem('recovery:'+key,String(value)); } catch {}
    }
    show();
  }
  function get(key,fallback=null) {
    if (values.has(key)) return values.get(key)===null?fallback:values.get(key);
    try {
      const value=localStorage.getItem(key);
      values.set(key,value); persisted.set(key,value);
      return value===null?fallback:value;
    } catch {
      report(key,null,'Saved state could not be read; changes remain in this page.');
      return fallback;
    }
  }
  function set(key,value) {
    const text=String(value); values.set(key,text);
    try {
      const current=localStorage.getItem(key);
      if(conflicts.has(key)||(persisted.has(key)&&current!==persisted.get(key))) {
        conflicts.add(key); recovery.set(key,current);
        issues.set(key,'Another tab changed this data. This page’s edits were kept in memory; the other tab’s saved data was not overwritten. Export a backup before reloading this page.');show();return false;
      }
      localStorage.setItem(key,text);persisted.set(key,text);issues.delete(key);show();return true;
    }
    catch { issues.set(key,'Changes could not be saved; the current edits remain in memory.'); show(); return false; }
  }
  function remove(key) {
    values.set(key,null);
    try {
      const current=localStorage.getItem(key);
      if(conflicts.has(key)||(persisted.has(key)&&current!==persisted.get(key))) {
        conflicts.add(key);recovery.set(key,current);
        issues.set(key,'Another tab changed this data. Reload this page before clearing it.');show();return false;
      }
      localStorage.removeItem(key);persisted.set(key,null);issues.delete(key);show();return true;
    }
    catch { issues.set(key,'Saved state could not be cleared.'); show(); return false; }
  }
  function json(key,fallback,valid=()=>true) {
    const raw=get(key);
    if (raw===null) return fallback;
    try {
      const value=JSON.parse(raw);
      if (!valid(value)) throw new Error('shape');
      return value;
    } catch {
      report(key,raw,'Saved data has an invalid format. A usable default was loaded and the original data is available in the recovery backup.');
      return fallback;
    }
  }
  function subscribe(key,callback) {
    if(!listeners.has(key))listeners.set(key,new Set());
    listeners.get(key).add(callback);
    return ()=>listeners.get(key)?.delete(callback);
  }
  function synchronize(keys) {
    keys.forEach(key=>{
      let next;
      try{next=localStorage.getItem(key)}catch{report(key,null,'Saved state from another tab could not be read; current edits remain in this page.');return}
      if(next===persisted.get(key))return;
      if(issues.has(key)||conflicts.has(key)) {
        conflicts.add(key);recovery.set(key,next);
        issues.set(key,'Another tab changed saved data while this page had unsaved changes. Export a backup before reloading.');show();return;
      }
      persisted.set(key,next);values.set(key,next);
      listeners.get(key)?.forEach(callback=>callback(next));
    });
  }
  window.addEventListener('storage',event=>{
    try{if(event.storageArea&&event.storageArea!==localStorage)return}catch{return}
    synchronize(event.key===null?[...values.keys()]:values.has(event.key)?[event.key]:[]);
  });
  window.addEventListener('pageshow',()=>synchronize([...values.keys()]));
  document.addEventListener('visibilitychange',()=>{if(document.visibilityState==='visible')synchronize([...values.keys()])});
  // OSCP mode is the default until the visitor turns it off; the default itself is not written.
  if(get('examMode')===null)values.set('examMode','1');
  window.OSCPStore={get,set,remove,json,report,download,subscribe};
  document.addEventListener('DOMContentLoaded',show,{once:true});
})();
