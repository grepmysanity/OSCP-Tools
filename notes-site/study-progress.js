/* Optional local learning records. Uses studyModes.v1.*; the shared store may retain recovery:studyModes.v1.* backups. */
(() => {
  'use strict';
  const core=window.StudyCore,catalog=window.STUDY_REGISTRY,store=window.OSCPStore,modes=window.StudyModes;
  if(!core||!catalog||!store||!modes?.ready)return;
  const KEY='studyModes.v1.evidence',mode=modes.active;
  const unitIds=catalog.learning_units.map(u=>u.id);
  const modules=Object.fromEntries(catalog.modes.map(m=>[m.value,m.modules.map(v=>v.id)]));
  const form=document.getElementById('study-evidence-form'),unit=form?.dataset.unit;
  const key=unit?mode+'/'+unit:null;
  const feedback=document.getElementById('study-evidence-feedback'),dataFeedback=document.getElementById('study-data-feedback');
  let state=core.empty(),dirty=false,conflict=false,unsafe=false,allowLeave=false,incoming=null,reuseSource=null,exportRequested=false,recoveryRaw=null;
  const say=(message,target=feedback||dataFeedback)=>{if(target)target.textContent=message;};
  const raw=store.get(KEY);
  recoveryRaw=raw;
  if(raw!==null){
    try{state=core.parse(raw,unitIds,modules);}
    catch(error){unsafe=true;store.report(KEY,raw,'Study data has an invalid format; original data is retained for recovery.');say('Saved study data was not loaded. Export recovery before replacing it. '+error.message);}
  }
  const recordContext=()=>Object.fromEntries(core.fields.map(field=>[field,form.elements.namedItem(field).value]));
  function draft(){return {status:form.elements.status.value,context:recordContext(),interval_days:Number(form.elements.interval_days.value),outcome:form.elements.namedItem('outcome')?.value||'not-assessed',updated_at:new Date().toISOString()};}
  function persist(next){
    if(unsafe||conflict){say('Saved study data needs recovery. Your current draft is retained here; export it before reloading.');return false;}
    try{core.validate(next,unitIds,modules);}catch(error){say('Study data could not be saved. '+error.message);return false;}
    state=next;
    const result=store.set(KEY,JSON.stringify(state));
    if(!result)say('Study changes remain in this page. Browser saving failed or another tab changed the data; export recovery before leaving.');
    return result;
  }
  function loadForm(){
    if(!form||dirty)return;
    const value=state.drafts[key]||state.records[key];
    if(value){for(const field of core.fields)form.elements.namedItem(field).value=value.context[field];form.elements.status.value=value.status;form.elements.interval_days.value=String(value.interval_days);}
    else form.reset();
    if(form.elements.namedItem('outcome'))form.elements.namedItem('outcome').value=value?.outcome||'not-assessed';
    const reasons=value&&!state.drafts[key]?core.recheck(value,unit,mode,catalog):[];
    if(!unsafe)say(value?(state.drafts[key]?'Restored study draft; it is not a completed practice record.':reasons.length?'Needs recheck: '+reasons.join(' ')+' The original attempt and history are retained.':'Restored self-reported record. Due '+new Date(value.due_at).toLocaleDateString()+'.'):'No study record for this unit in '+catalog.modes.find(m=>m.value===mode).label+'. Save reading or a changed-case attempt when useful.');
    renderHistory();
  }
  function renderHistory(){
    const list=document.getElementById('study-attempt-history');if(!list)return;list.replaceChildren();
    const attempts=state.history?.[key]||[];
    const label=document.createElement('p');label.textContent=attempts.length+' retained earlier attempts in this route. Intervals are personal planning choices; learner calibration is pending.';list.append(label);
    for(const attempt of [...attempts].reverse()){
      const details=document.createElement('details'),summary=document.createElement('summary'),text=document.createElement('p');
      summary.textContent=attempt.updated_at+' · '+attempt.status+' · '+(attempt.outcome||'not assessed')+' · self-reported';
      text.textContent=core.fields.map(f=>f+': '+attempt.context[f]).join(' | ');details.append(summary,text);list.append(details);
    }
  }
  function flushDraft(){
    if(!form||!dirty)return !unsafe&&!conflict;
    const next=JSON.parse(JSON.stringify(state));next.drafts[key]=draft();
    const result=persist(next);
    if(result){dirty=false;say('Study draft saved. Practice status is unchanged until Save study record is used.');}
    return result;
  }
  function snapshot(){
    const value=JSON.parse(JSON.stringify(state));
    if(form&&dirty)value.drafts[key]=draft();
    return value;
  }
  function download(value,name){
    const href=URL.createObjectURL(new Blob([JSON.stringify(value,null,2)],{type:'application/json'}));
    const link=document.createElement('a');link.href=href;link.download=name;link.click();setTimeout(()=>URL.revokeObjectURL(href),1000);
  }
  function exportData(){
    const value=snapshot();
    // Recovery includes invalid raw study data separately; never includes OSCP keys or credentials.
    if(unsafe||conflict)download({recovery_format:1,working_state:value,original_study_data:recoveryRaw},'study-recovery.json');
    else download(value,'encyclopedia-study-data.json');
    exportRequested=true;
    say('Study download requested. It contains only study records and drafts; check the file before leaving.',dataFeedback||feedback);
  }
  function reviewQueue(){
    const queue=document.getElementById('study-review-queue');if(!queue)return;
    queue.replaceChildren();
    const items=core.dueRecords(state,Date.now(),catalog).filter(([key])=>mode==='all'||key.startsWith(mode+'/'));
    if(!items.length){const p=document.createElement('p');p.textContent='No saved practice reviews are due in this view. Reading-only records do not enter the queue; this does not establish mastery.';queue.append(p);return;}
    for(const [recordKey,record] of items){
      const [track,unitId]=recordKey.split('/'),unit=catalog.learning_units.find(u=>u.id===unitId);
      const card=document.createElement('article');card.className='study-review-item';
      const title=document.createElement('a');title.href=unit.file+'?study='+track+'#changed-practice';title.textContent=catalog.modes.find(m=>m.value===track).label+' · '+unit.title;
      const reasons=core.recheck(record,unitId,track,catalog);
      const detail=document.createElement('p');detail.textContent=(reasons.length?'Needs recheck · '+reasons.join(' '):'Self-reported '+record.status+' · due '+new Date(record.due_at).toLocaleDateString()+'.')+' Reconstruct the method, then try a changed case. History and unrelated routes are retained.';
      const later=document.createElement('button');later.type='button';later.className='btn';later.textContent='Move review by 7 days';
      later.disabled=Boolean(reasons.length);later.addEventListener('click',()=>{const next=JSON.parse(JSON.stringify(state));next.records[recordKey].due_at=new Date(Date.now()+7*86400000).toISOString();next.records[recordKey].interval_days=7;if(persist(next)){reviewQueue();say('Review moved by seven days; no mastery status was changed.',dataFeedback);}});
      card.append(title,detail,later);queue.append(card);
    }
  }
  if(form){
    loadForm();document.getElementById('study-evidence-save').disabled=unsafe;
    form.addEventListener('input',()=>{dirty=true;say('Study draft has unsaved changes. Save the record or export before leaving.');});
    form.addEventListener('change',()=>{dirty=true;});
    form.addEventListener('submit',event=>{
      event.preventDefault();const current=draft();
      if(current.status!=='read'&&core.fields.some(f=>!current.context[f].trim())){say('Complete the context and assistance fields before recording changed practice or review. A draft can still be saved when switching modes.');return;}
      const outcome=form.elements.namedItem('outcome')?.value||'not-assessed';
      const next=core.saveAttempt(state,key,{...current,outcome,revisions:core.revisions(unit,mode,catalog),due_at:new Date(Date.now()+current.interval_days*86400000).toISOString(),provenance:'self-reported',reused_from:null});
      if(persist(next)){dirty=false;say('Self-reported '+current.status+' saved for '+mode+'. Next review '+new Date(next.records[key].due_at).toLocaleDateString()+'. Earlier attempts are retained; objectives and other tracks remain separate.');reviewQueue();renderHistory();}
    });
    const sourceSelect=document.getElementById('study-reuse-mode');
    for(const m of catalog.modes.filter(m=>m.value!==mode)){const option=document.createElement('option');option.value=m.value;option.textContent=m.label;sourceSelect.append(option);}
    sourceSelect.disabled=false;document.getElementById('study-reuse-compare').disabled=false;
    const reuseFeedback=document.getElementById('study-reuse-feedback'),comparison=document.getElementById('study-reuse-comparison'),confirm=document.getElementById('study-reuse-confirm');
    const compare=()=>{
      reuseSource=sourceSelect.value+'/'+unit;const source=state.records[reuseSource];comparison.replaceChildren();confirm.disabled=true;
      document.getElementById('study-reuse-recency').checked=false;
      if(!source||source.status==='read'){say('No changed-case/review record for this unit in the source route. Keep existing reading as background.',reuseFeedback);return;}
      if(!core.receivingRequirement(unit,mode,catalog)){say('This unit is not mapped to the receiving route. Keep this record as background; choose its applicable route and requirement.',reuseFeedback);return;}
      if(core.recheck(source,unit,sourceSelect.value,catalog).length){say('The source record needs recheck against its current unit/policy or reported result. Preserve it as background and make a fresh attempt before reuse.',reuseFeedback);return;}
      const rows=core.compare(source.context,recordContext());
      const list=document.createElement('ul');for(const row of rows){const li=document.createElement('li');li.textContent=row.field+': '+(row.matches?'same nonempty context':'different or missing context');list.append(li);}comparison.append(list);
      confirm.disabled=!rows.every(row=>row.matches);
      say(rows.every(row=>row.matches)?'Context matches. Check recency and the receiving requirement before explicit reuse.':'Context differs. Keep this evidence as background and practise the receiving task; completion is not copied.',reuseFeedback);
    };
    document.getElementById('study-reuse-compare').addEventListener('click',compare);
    sourceSelect.addEventListener('change',()=>{confirm.disabled=true;reuseSource=null;});
    form.addEventListener('input',()=>{confirm.disabled=true;reuseSource=null;});
    confirm.addEventListener('click',()=>{
      const source=state.records[reuseSource];
      const requirement=document.getElementById('study-reuse-requirement')?.value?.trim();
      if(!source||!requirement||!document.getElementById('study-reuse-recency').checked||!core.receivingRequirement(unit,mode,catalog)||core.recheck(source,unit,reuseSource.split('/')[0],catalog).length||!core.compare(source.context,recordContext()).every(r=>r.matches)){say('Compare current matching evidence, describe the receiving requirement, and explicitly check its recency and result first.',reuseFeedback);return;}
      const at=new Date().toISOString();
      const next=core.saveAttempt(state,key,{...JSON.parse(JSON.stringify(source)),revisions:core.revisions(unit,mode,catalog),updated_at:at,due_at:new Date(Date.now()+source.interval_days*86400000).toISOString(),reused_from:reuseSource,reuse_check:{receiving_requirement:requirement,source_updated_at:source.updated_at,assessed_at:at}});
      if(persist(next)){dirty=false;say('Matching evidence reused explicitly; the receiving requirement and source date are recorded. Progress remains self-reported and separate from full objective coverage.',reuseFeedback);loadForm();reviewQueue();}
    });
  }
  document.querySelectorAll('[data-study-export]').forEach(button=>{button.disabled=false;button.addEventListener('click',exportData);});
  if(unsafe){
    const recovery=document.createElement('div');recovery.className='study-feedback';
    const message=document.createElement('p');message.textContent='Invalid saved study data is retained in recovery. Export it first, then explicitly replace this namespace with the usable working state. A recovery JSON can be imported through preview after reload; only its working_state is merged.';
    const button=document.createElement('button');button.type='button';button.className='btn';button.textContent='Replace invalid study data after export';
    button.addEventListener('click',()=>{
      if(!exportRequested){say('Export recovery and check the downloaded file before replacement.');return;}
      if(conflict){say('Another tab changed the data. Export recovery and reload instead of overwriting that tab.');return;}
      const next=snapshot();
      try{core.validate(next,unitIds,modules);}catch(error){say('Working state is not usable yet. '+error.message);return;}
      if(store.set(KEY,JSON.stringify(next))){state=next;unsafe=false;dirty=false;recovery.hidden=true;if(form)document.getElementById('study-evidence-save').disabled=false;const importer=document.getElementById('study-import-file');if(importer)importer.disabled=false;say('Usable study state saved. The invalid original remains in recovery; no OSCP keys were replaced.');}
      else say('Replacement could not be saved. Recovery remains available; keep the page open or reload after export.');
    });
    recovery.append(message,button);(feedback||dataFeedback||document.querySelector('main'))?.after(recovery);
  }
  document.querySelectorAll('[data-study-resume]').forEach(button=>{
    button.disabled=false;button.addEventListener('click',()=>{const next=JSON.parse(JSON.stringify(state));next.resumes[mode]=button.dataset.studyResume;if(persist(next)){const target=document.getElementById('study-resume-status');say('Return point saved: '+button.dataset.studyResume+'. Open it explicitly from the route; this page will not auto-jump.',target);}});
  });
  const resume=document.getElementById('study-resume-status');
  if(resume&&!new URLSearchParams(location.search).has('module')&&state.resumes[mode]){
    const module=catalog.modes.find(m=>m.value===mode).modules.find(m=>m.id===state.resumes[mode]);
    if(module){const link=document.createElement('a');link.href='#'+module.anchor;link.textContent='Resume at '+module.id+': '+module.title;resume.append(link);}
  }
  const input=document.getElementById('study-import-file'),preview=document.getElementById('study-import-preview');
  if(input){
    input.disabled=unsafe;
    input.addEventListener('change',async()=>{
      incoming=null;preview.hidden=true;
      const file=input.files[0];if(!file)return;
      try{
        if(file.size>1024*1024)throw new Error('Import exceeds 1 MiB.');
        incoming=core.parse(await file.text(),unitIds,modules);const counts=core.preview(state,incoming);
        document.getElementById('study-import-summary').textContent=counts.added+' new entries; '+counts.conflicts+' conflicting entries. Current study data remains unchanged until Apply previewed merge.';
        preview.hidden=false;say('Import validated. Choose how to handle overlapping entries, then apply or cancel.',dataFeedback);
      }catch(error){say('Import rejected; current data is unchanged. '+error.message,dataFeedback);}
    });
    document.getElementById('study-import-cancel').addEventListener('click',()=>{incoming=null;preview.hidden=true;input.value='';say('Import cancelled; current data is unchanged.',dataFeedback);});
    document.getElementById('study-import-commit').addEventListener('click',()=>{
      if(!incoming)return;
      if(dirty&&!flushDraft()){say('Save/export the current draft before merging.',dataFeedback);return;}
      const next=core.merge(state,incoming,document.getElementById('study-import-conflicts').value==='incoming');
      if(persist(next)){incoming=null;preview.hidden=true;input.value='';loadForm();reviewQueue();say('Previewed study merge saved. No OSCP data or credentials were imported.',dataFeedback);}
    });
  }
  store.subscribe(KEY,value=>{
    recoveryRaw=value;
    if(dirty||unsafe){conflict=true;say('Another tab changed study data while this page had an unsaved draft. The draft stays here; export recovery before reloading.');return;}
    try{state=value===null?core.empty():core.parse(value,unitIds,modules);loadForm();reviewQueue();say('Study records refreshed from another tab; this page’s route is unchanged.',dataFeedback||feedback);}
    catch(error){unsafe=true;say('Another tab supplied invalid study data. Current working records remain here; export recovery.',dataFeedback||feedback);}
  });
  window.addEventListener('beforeunload',event=>{if(!allowLeave&&(dirty||unsafe||conflict)){event.preventDefault();event.returnValue='';}});
  reviewQueue();
  window.StudyProgress={flushDraft,exportData,permitLeave:()=>{allowLeave=true;}};
})();
