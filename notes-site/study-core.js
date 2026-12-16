/* Pure study-state rules. No target execution, storage access or exam-state writes. */
((root) => {
  'use strict';
  const modes = ['all','pen200','gxpn','gxcs','gxpt','osep','cissp','cpts'];
  const routes = {'study.html':'pen200','study-gxpn.html':'gxpn','study-gxcs.html':'gxcs','study-gxpt.html':'gxpt','study-osep.html':'osep','study-cissp.html':'cissp','study-cpts.html':'cpts'};
  const fields = ['task','platform','build','artifact','rights','interpretation','hints'];
  const forbidden = new Set(['__proto__','prototype','constructor']);
  const plain = value => value && typeof value === 'object' && !Array.isArray(value) && [Object.prototype,null].includes(Object.getPrototypeOf(value));
  function bounded(value, max=1000) {
    return typeof value==='string' && value.length<=max && !/<\/?[a-z][^>]*>/i.test(value);
  }
  function rejectKeys(value) {
    if(!value || typeof value!=='object')return;
    for(const key of Object.keys(value)) {
      if(forbidden.has(key))throw new Error('Import contains a forbidden object key.');
      rejectKeys(value[key]);
    }
  }
  function exactKeys(value, allowed) {
    return plain(value) && Object.keys(value).every(key=>allowed.includes(key));
  }
  const date = value => typeof value==='string' && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{3})?Z$/.test(value) && Number.isFinite(Date.parse(value)) && new Date(value).toISOString().replace('.000Z','Z')===value.replace('.000Z','Z');
  function resolve({file,query,saved,legacy}) {
    const warnings=[];
    const known=modes.includes(query);
    if(query!==null&&!known)warnings.push('Unknown study mode; showing a safe route.');
    if(Object.hasOwn(routes,file)) {
      if(known&&query!==routes[file])warnings.push('The opened route takes precedence over the study query.');
      return {mode:routes[file],reason:'route',warnings};
    }
    if(query!==null)return {mode:known?query:'all',reason:known?'query':'unknown',warnings};
    if(modes.includes(saved))return {mode:saved,reason:'saved',warnings};
    if(saved!==null)warnings.push('Invalid saved study preference was ignored.');
    return {mode:legacy==='1'?'pen200':'all',reason:'legacy',warnings};
  }
  function contextualLink(href,base,mode) {
    if(!modes.includes(mode))return href;
    // A pure same-document fragment carries no cross-page context: rewriting it to
    // a full study-decorated URL turns an in-page jump into a reload and breaks
    // same-page anchor tracking (href no longer equals location.hash).
    if(href.startsWith('#'))return href;
    const url=new URL(href,base),source=new URL(base);
    if(url.origin!==source.origin||!url.pathname.endsWith('.html')||url.searchParams.has('study'))return href;
    const file=url.pathname.split('/').pop();url.searchParams.set('study',routes[file]||mode);
    return url.href;
  }
  const empty = () => ({schema:1,records:{},drafts:{},resumes:{},history:{}});
  const hash = value => typeof value==='string' && /^[a-f0-9]{64}$/.test(value);
  function validRecord(record,validKey,key) {
    if(!exactKeys(record,['status','context','updated_at','due_at','interval_days','provenance','reused_from','revisions','reuse_check','outcome']))return false;
    if(!['read','practised','reviewed'].includes(record.status)||!validContext(record.context)||!date(record.updated_at)||!date(record.due_at)||![1,3,7,14,30].includes(record.interval_days)||record.provenance!=='self-reported')return false;
    if(record.reused_from!==null && (!validKey(record.reused_from)||record.reused_from===key))return false;
    if(record.revisions!==undefined&&(!exactKeys(record.revisions,['unit','policy'])||!hash(record.revisions.unit)||!hash(record.revisions.policy)))return false;
    if(record.reuse_check!==undefined&&(!exactKeys(record.reuse_check,['receiving_requirement','source_updated_at','assessed_at'])||!bounded(record.reuse_check.receiving_requirement,1000)||!record.reuse_check.receiving_requirement.trim()||!date(record.reuse_check.source_updated_at)||!date(record.reuse_check.assessed_at)||record.reused_from===null))return false;
    if(record.outcome!==undefined&&!['not-assessed','met','needs-recheck','inconclusive'].includes(record.outcome))return false;
    return true;
  }
  function validContext(value) {
    return exactKeys(value,fields) && fields.every(f=>Object.hasOwn(value,f)&&bounded(value[f],1000));
  }
  function validate(value, units, modules) {
    rejectKeys(value);
    if(!exactKeys(value,['schema','records','drafts','resumes','history'])||value.schema!==1||!plain(value.records)||!plain(value.drafts)||!plain(value.resumes)||(value.history!==undefined&&!plain(value.history)))throw new Error('Unsupported study data format.');
    if(Object.keys(value.records).length>200 || Object.keys(value.drafts).length>200)throw new Error('Too many study records.');
    const validKey=key=>{
      const bits=key.split('/');
      return bits.length===2&&modes.includes(bits[0])&&units.includes(bits[1]);
    };
    for(const [key,record] of Object.entries(value.records)) {
      if(!validKey(key)||!validRecord(record,validKey,key))throw new Error('Invalid or unverified study record; this release cannot import it.');
    }
    if(Object.keys(value.history||{}).length>200)throw new Error('Too many study histories.');
    for(const [key,attempts] of Object.entries(value.history||{})) {
      if(!validKey(key)||!Array.isArray(attempts)||attempts.length>100||attempts.some(r=>!validRecord(r,validKey,key)))throw new Error('Invalid study history. Export older attempts before exceeding 100 retained attempts per unit/route.');
    }
    for(const [key,draft] of Object.entries(value.drafts)) {
      if(!validKey(key)||!exactKeys(draft,['status','context','interval_days','updated_at','outcome'])||!validContext(draft.context)||!['read','practised','reviewed'].includes(draft.status)||![1,3,7,14,30].includes(draft.interval_days)||!date(draft.updated_at)||(draft.outcome!==undefined&&!['not-assessed','met','needs-recheck','inconclusive'].includes(draft.outcome)))throw new Error('Invalid study draft.');
    }
    for(const [mode,module] of Object.entries(value.resumes)) {
      if(!modes.includes(mode)||typeof module!=='string'||!modules[mode]?.includes(module))throw new Error('Unknown resume module.');
    }
    if(JSON.stringify(value).length>1024*1024)throw new Error('Study data exceeds 1 MiB. Export the retained history before adding more attempts.');
    return value;
  }
  function parse(text,units,modules) {
    if(typeof text!=='string'||text.length>1024*1024)throw new Error('Study import must be no larger than 1 MiB.');
    let value=JSON.parse(text);
    rejectKeys(value);
    if(plain(value)&&value.recovery_format===1){
      if(!exactKeys(value,['recovery_format','working_state','original_study_data'])||!Object.hasOwn(value,'working_state')||!(value.original_study_data===null||typeof value.original_study_data==='string'))throw new Error('Invalid recovery envelope.');
      value=value.working_state;
    }
    return validate(value,units,modules);
  }
  function compare(left,right) {
    return fields.map(field=>({field,left:left?.[field]||'',right:right?.[field]||'',matches:Boolean(left?.[field]&&right?.[field]&&left[field].trim()===right[field].trim())}));
  }
  function canReuse(left,right) {
    return compare(left,right).every(row=>row.matches);
  }
  function merge(current,incoming,useIncoming=false) {
    const result=JSON.parse(JSON.stringify(current));
    result.history=result.history||{};
    for(const category of ['records','drafts','resumes'])for(const [key,value] of Object.entries(incoming[category])) {
      if(category==='records'&&useIncoming&&Object.hasOwn(result.records,key)&&JSON.stringify(result.records[key])!==JSON.stringify(value)) {
        result.history[key]=deduplicate([...(result.history[key]||[]),result.records[key]]);
      }
      if(category==='records'&&!useIncoming&&Object.hasOwn(result.records,key)&&JSON.stringify(result.records[key])!==JSON.stringify(value))result.history[key]=deduplicate([...(result.history[key]||[]),value]);
      if(!Object.hasOwn(result[category],key)||useIncoming)result[category][key]=JSON.parse(JSON.stringify(value));
    }
    for(const [key,attempts] of Object.entries(incoming.history||{}))result.history[key]=deduplicate([...(result.history[key]||[]),...attempts]);
    return result;
  }
  function deduplicate(attempts){const seen=new Set();return attempts.filter(r=>{const key=JSON.stringify(r);if(seen.has(key))return false;seen.add(key);return true;});}
  function saveAttempt(current,key,record) {
    const next=JSON.parse(JSON.stringify(current));next.history=next.history||{};
    if(next.records[key])next.history[key]=deduplicate([...(next.history[key]||[]),next.records[key]]);
    next.records[key]=JSON.parse(JSON.stringify(record));delete next.drafts[key];return next;
  }
  function revisions(unitId,track,catalog) {
    const unit=catalog.learning_units.find(u=>u.id===unitId),policy=catalog.policies.find(p=>p.mode===track);
    return {unit:unit?.revision||'',policy:policy?.revision||catalog.reading_policy_revision||''};
  }
  function recheck(record,unitId,track,catalog) {
    if(record.status==='read')return [];
    const current=revisions(unitId,track,catalog),reasons=[];
    if(record.outcome==='needs-recheck'||record.outcome==='inconclusive')reasons.push('The latest self-reported attempt needs another check.');
    if(!record.revisions)reasons.push('This older record has no unit/policy revision; compare it with the current requirement.');
    else {
      if(record.revisions.unit!==current.unit)reasons.push('The unit or its declared source dependencies changed.');
      if(record.revisions.policy!==current.policy)reasons.push('The receiving route policy changed.');
    }
    return reasons;
  }
  function receivingRequirement(unitId,track,catalog) {
    const unit=catalog.learning_units.find(u=>u.id===unitId);
    return Boolean(unit&&(track==='all'||unit.modes.includes(track)));
  }
  function preview(current,incoming) {
    let added=0,conflicts=0;
    for(const category of ['records','drafts','resumes'])for(const key of Object.keys(incoming[category])) {
      if(Object.hasOwn(current[category],key)&&JSON.stringify(current[category][key])!==JSON.stringify(incoming[category][key]))conflicts++;
      else if(!Object.hasOwn(current[category],key))added++;
    }
    for(const [key,attempts] of Object.entries(incoming.history||{}))if(JSON.stringify(current.history?.[key]||[])!==JSON.stringify(attempts))added+=attempts.filter(r=>!(current.history?.[key]||[]).some(old=>JSON.stringify(old)===JSON.stringify(r))).length;
    return {added,conflicts};
  }
  function dueRecords(state,now=Date.now(),catalog=null) {
    return Object.entries(state.records).filter(([key,r])=>r.status!=='read'&&(Date.parse(r.due_at)<=now||(catalog&&recheck(r,key.split('/')[1],key.split('/')[0],catalog).length))).sort((a,b)=>Date.parse(a[1].due_at)-Date.parse(b[1].due_at));
  }
  const api={modes,routes,fields,resolve,contextualLink,empty,validate,parse,compare,canReuse,merge,preview,dueRecords,saveAttempt,revisions,recheck,receivingRequirement};
  if(typeof module==='object'&&module.exports)module.exports=api;
  else {
    root.StudyCore=api;
    // If the mode bootstrap is missing, default to readable full-reference UI without touching examMode.
    if(root.document?.body)root.document.body.dataset.studyVisibility='full';
    root.StudyModes={ready:false,active:'all',examNavigationFocus:()=>false,tier:()=>null,searchBonus:()=>0,matchesRoute:()=>true,fallbackSearchEntries:()=>[]};
  }
})(typeof window==='object'?window:globalThis);
