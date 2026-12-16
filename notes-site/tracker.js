/* Local tracker: independent evidence, bounded exam slots, shared validation. */
(() => {
  'use strict';
  const KEY='oscp-tracker-v1',store=window.OSCPStore;
  const STATUS=['none','progress','stuck','pwned'],STLABEL={none:'—',progress:'In progress',stuck:'STUCK',pwned:'Pwned!'};
  const OS=['unset','win','lin'],OSLABEL={unset:'set OS',win:'Windows',lin:'Linux'},TYPES=['Machine','Academy','Pro Lab','Challenge'];
  const SLOTS=['standalone-1','standalone-2','standalone-3'],AD_SLOTS=['ad-1','ad-2','ad-3'];
  const OUTCOMES=['unknown','independent','hinted','failed'];
  const OUTLABEL={unknown:'Not recorded',independent:'Independent',hinted:'Used a hint',failed:'Failed'};
  const METRICS=['footholdOutcome','peOutcome','replayFoothold','replayPE'];
  const MINUTES=['footholdMinutes','peMinutes','replayFootholdMinutes','replayPEMinutes'];
  const CONTEXT=['consumer','toolBuild','referenceAnchor','recognitionTrigger','failureDiscriminator','adHosts','adDependencies'];
  const HINTS=['hintFoothold','hintPE','replayHintFoothold','replayHintPE'];
  const attemptBlank=()=>({...Object.fromEntries(METRICS.map(k=>[k,'unknown'])),...Object.fromEntries(MINUTES.map(k=>[k,null])),...Object.fromEntries(CONTEXT.map(k=>[k,''])),...Object.fromEntries(HINTS.map(k=>[k,'unknown'])),practiceKind:'standalone',evidenceComplete:false});
  function validDate(value){
    if(value===undefined||value===null||value==='')return '';
    if(typeof value!=='string'||!/^\d{4}-\d{2}-\d{2}$/.test(value)||!Number.isFinite(Date.parse(value+'T00:00:00Z'))||new Date(value+'T00:00:00Z').toISOString().slice(0,10)!==value)throw new Error('invalid exam date');
    return value;
  }
  function attempt(source){
    const out=attemptBlank();
    for(const k of METRICS){if(source[k]!==undefined&&!OUTCOMES.includes(source[k]))throw new Error('invalid stage outcome');out[k]=source[k]??'unknown'}
    for(const k of MINUTES){const v=source[k]??null;if(v!==null&&(typeof v!=='number'||!Number.isFinite(v)||v<0||v>100000))throw new Error('invalid elapsed minutes');out[k]=v}
    for(const k of HINTS){if(source[k]!==undefined&&!['unknown','none','nudge','walkthrough'].includes(source[k]))throw new Error('invalid hint level');out[k]=source[k]??'unknown'}
    for(const k of CONTEXT){if(source[k]!==undefined&&typeof source[k]!=='string')throw new Error('invalid attempt context');out[k]=source[k]??''}
    if(source.practiceKind!==undefined&&!['standalone','ad-chain'].includes(source.practiceKind))throw new Error('invalid practice kind');out.practiceKind=source.practiceKind??'standalone';
    out.evidenceComplete=source.evidenceComplete===true;return out;
  }
  const uid=()=>window.crypto?.randomUUID?.()||'row-'+Date.now().toString(36)+'-'+Math.random().toString(36).slice(2);
  const blank=(type,slot='')=>({id:uid(),slot,name:'',type,status:'none',ip:'',os:type==='AD'?'win':'unset',creds:'',local:false,proof:false,localShot:false,localSubmit:false,proofShot:false,proofSubmit:false,notes:'',platform:'',historicalLabel:'',roadmapRow:null,attempts:[],...attemptBlank()});
  const DEFAULT=()=>({mode:'exam',rows:[...AD_SLOTS.map(slot=>blank('AD',slot)),...SLOTS.map(slot=>blank('Standalone',slot))],trainingRows:[blank('Machine')],adpts:0,adVerified:false});
  function normalize(candidate) {
    if(!candidate||typeof candidate!=='object'||Array.isArray(candidate)||!Array.isArray(candidate.rows)||
       (candidate.trainingRows!==undefined&&!Array.isArray(candidate.trainingRows)))throw new Error('invalid board shape');
    if(candidate.version!==undefined&&![1,2,3].includes(candidate.version))throw new Error('unsupported board version');
    if(candidate.adpts!==undefined&&candidate.adpts!==null&&!['number','string'].includes(typeof candidate.adpts))throw new Error('invalid AD points');
    const ids=new Set(),slots=new Set();let legacyStandalone=0,legacyAD=0;
    function row(source,training) {
      if(!source||typeof source!=='object'||Array.isArray(source))throw new Error('invalid row');
      const r=blank(training?'Machine':'Auxiliary');
      for(const key of ['name','ip','creds','notes','platform','historicalLabel']) {
        const value=source[key]??'';if(typeof value!=='string')throw new Error('invalid text field');
        r[key]=value;
      }
      r.id=typeof source.id==='string'&&source.id&&!ids.has(source.id)?source.id:uid();ids.add(r.id);
      r.status=STATUS.includes(source.status)?source.status:'none';r.os=OS.includes(source.os)?source.os:'unset';
      for(const key of ['local','proof','localShot','localSubmit','proofShot','proofSubmit'])r[key]=source[key]===true;
      if(training){
        r.type=TYPES.includes(source.type)?source.type:'Machine';Object.assign(r,attempt(source));
        r.roadmapRow=Number.isInteger(source.roadmapRow)&&source.roadmapRow>=2?source.roadmapRow:null;
        if(source.attempts!==undefined&&(!Array.isArray(source.attempts)||source.attempts.length>1000))throw new Error('invalid attempt history');
        r.attempts=(source.attempts??[]).map(a=>{
          if(!a||typeof a!=='object'||typeof a.recordedAt!=='string'||!Number.isFinite(Date.parse(a.recordedAt)))throw new Error('invalid recorded attempt');
          const snapshot=attempt(a);for(const k of ['name','platform','notes']){if(a[k]!==undefined&&typeof a[k]!=='string')throw new Error('invalid history text');snapshot[k]=a[k]??''}
          return {...snapshot,recordedAt:a.recordedAt};
        });
      }
      else {
        let slot=source.slot;
        if(slot===undefined) {
          if(source.type==='AD'&&legacyAD<3)slot=AD_SLOTS[legacyAD++];
          else if(source.type==='Standalone'&&legacyStandalone<3)slot=SLOTS[legacyStandalone++];
        }
        if([...SLOTS,...AD_SLOTS].includes(slot)&&!slots.has(slot)){r.slot=slot;slots.add(slot)}
        r.type=AD_SLOTS.includes(r.slot)?'AD':SLOTS.includes(r.slot)?'Standalone':'Auxiliary';
      }
      return r;
    }
    return {
      version:3,mode:candidate.mode==='training'?'training':'exam',examDate:validDate(candidate.examDate),policyReviewed:'2026-10-27',
      rows:candidate.rows.map(r=>row(r,false)),
      trainingRows:(candidate.trainingRows??DEFAULT().trainingRows).map(r=>row(r,true)),
      adpts:Math.max(0,Math.min(40,Math.round((Number(candidate.adpts)||0)/10)*10)),adVerified:candidate.adVerified===true
    };
  }
  let data,raw=store.get(KEY);
  try { data=raw===null?normalize(DEFAULT()):normalize(JSON.parse(raw)); }
  catch {data=normalize(DEFAULT());store.report(KEY,raw,'Tracker data has an invalid format. A default board was loaded; the original is available in the recovery backup.')}
  const body=document.getElementById('body'),pts=document.getElementById('pts'),bar=document.getElementById('bar'),adIn=document.getElementById('adpts'),
    adVerified=document.getElementById('adVerified'),submittedPts=document.getElementById('submittedPts'),passmsg=document.getElementById('passmsg'),
    undoButton=document.getElementById('undo'),trackerStatus=document.getElementById('trackerStatus');
  const examDate=document.getElementById('examDate'),trainingSummary=document.getElementById('trainingSummary');
  examDate.value=data.examDate;
  const save=()=>store.set(KEY,JSON.stringify(data));
  const activeRows=()=>data.mode==='training'?data.trainingRows:data.rows;
  const esc=value=>String(value??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  const duplicateRows=()=>{
    const ips=new Set(),names=new Set(),duplicates=new Set();
    const identity=r=>({ip:r.ip.trim().toLowerCase(),name:r.name.trim().toLowerCase()});
    const remember=r=>{const value=identity(r);if(value.ip)ips.add(value.ip);if(value.name)names.add(value.name)};
    data.rows.filter(r=>AD_SLOTS.includes(r.slot)).forEach(remember);
    data.rows.filter(r=>SLOTS.includes(r.slot)).forEach(r=>{
      const value=identity(r);
      if((value.ip&&ips.has(value.ip))||(value.name&&names.has(value.name)))duplicates.add(r.id);
      else remember(r);
    });
    return duplicates;
  };
  function score() {
    let submitted=data.adpts,documented=data.adVerified?data.adpts:0;
    const duplicates=duplicateRows();
    const counted=new Set();
    data.rows.filter(r=>SLOTS.includes(r.slot)&&!duplicates.has(r.id)).forEach(r=>{
      if(counted.has(r.slot))return;counted.add(r.slot);
      if(r.localSubmit)submitted+=10;if(r.proofSubmit)submitted+=10;
      if(r.local&&r.localShot&&r.localSubmit)documented+=10;
      if(r.proof&&r.proofShot&&r.proofSubmit)documented+=10;
    });
    pts.textContent=documented;submittedPts.textContent=submitted;
    const knownDate=Boolean(data.examDate);
    const legacy=knownDate&&data.examDate<'2026-12-01'; // Pre-Dec 1 exam; date-only UTC boundary 08:00 GMT on Dec 1.
    const reaches=legacy&&documented>=70;
    bar.style.width=documented+'%';bar.classList.toggle('passed',reaches);pts.className='big'+(reaches?' pass':'');
    passmsg.textContent=!knownDate?
      'Exam date not set. Select the exam date to apply a planning model. Documented points are a progress estimate only.':
      legacy?
        ((reaches?'Legacy 70/100 planning threshold reached. ':'Legacy pre-December 1, 2026 model: 70/100 planning threshold. ')+
         'Documented points are only an estimate; screenshots, proof submissions and OffSec grading govern actual credit.'):
        'Exams on or after December 1, 2026 at 08:00 GMT use equated scaled scoring. Raw points are for progress only; no universal 70-point passing calculation exists. Confirm the exact exam start date/time with OffSec.';
    passmsg.textContent+=' Official policy checked October 27, 2026. Never infer an official scaled result.';
    if(duplicates.size)passmsg.textContent+=' Duplicate target rows are excluded from both estimates.';
    updateTrainingSummary();
  }
  function trainingIdentity(r){return r.platform.trim().toLowerCase()+'\u241f'+r.name.trim().toLowerCase()}
  function updateTrainingSummary(){
    const seen=new Set();let verified=0,firsts=0,recorded=0,duplicates=0,chains=0;
    data.trainingRows.forEach(r=>{
      if(r.footholdOutcome!=='unknown'||r.peOutcome!=='unknown')recorded++;
      const key=trainingIdentity(r);if(r.name.trim()&&seen.has(key)){duplicates++;return}seen.add(key);
      const hostLines=r.adHosts.split('\n').map(s=>s.split('|').map(t=>t.trim())).filter(parts=>parts.length>=3&&parts.slice(0,3).every(Boolean));
      const chainComplete=r.practiceKind!=='ad-chain'||(new Set(hostLines.map(p=>p[0].toLowerCase())).size>=3&&r.adDependencies.trim());
      const documented=r.name.trim()&&r.platform.trim()&&CONTEXT.slice(0,5).every(k=>r[k].trim())&&chainComplete&&r.evidenceComplete;
      if(documented&&r.footholdOutcome==='independent'&&r.peOutcome==='independent'&&r.footholdMinutes>0&&r.peMinutes>0&&r.hintFoothold==='none'&&r.hintPE==='none')firsts++;
      if(documented&&r.replayFoothold==='independent'&&r.replayPE==='independent'&&r.replayFootholdMinutes>0&&r.replayPEMinutes>0&&r.replayHintFoothold==='none'&&r.replayHintPE==='none'){verified++;if(r.practiceKind==='ad-chain')chains++}
    });
    trainingSummary.textContent=data.trainingRows.length+' targets · '+recorded+' with recorded first-attempt outcomes · '+firsts+' independent timed first attempts · '+verified+' independent timed blind replays with no hints and complete evidence/context. '+chains+' include three distinct AD hosts and identity/DNS/time/route notes. '+duplicates+' duplicate platform/name rows excluded. Unknown outcomes and blank times earn no readiness credit. Historical hint use remains separate from later independent replays.';
    const analytics=document.getElementById('readinessAnalytics');
    if(analytics){
      const active=data.trainingRows.filter(r=>r.name.trim());
      const count=active.length;let foothold=0,pe=0,unattempted=0,replays=0,hints=0,ad=0;
      const times=[];const byPlatform=new Map();
      for(const row of active){
        if(row.footholdOutcome==='independent')foothold++;
        if(row.peOutcome==='independent')pe++;
        if(row.footholdOutcome==='unknown'&&row.peOutcome==='unknown')unattempted++;
        if(row.replayFoothold==='independent'&&row.replayPE==='independent'&&row.replayHintFoothold==='none'&&row.replayHintPE==='none')replays++;
        if(['nudge','walkthrough'].includes(row.hintFoothold)||['nudge','walkthrough'].includes(row.hintPE))hints++;
        if(row.practiceKind==='ad-chain')ad++;
        if(row.footholdMinutes>0&&row.peMinutes>0)times.push(row.footholdMinutes+row.peMinutes);
        const p=row.platform.trim()||'Unspecified';byPlatform.set(p,(byPlatform.get(p)||0)+1);
      }
      times.sort((a,b)=>a-b);
      const median=times.length?Number((times.length%2?times[(times.length-1)/2]:(times[times.length/2-1]+times[times.length/2])/2).toFixed(1))+' minutes':'insufficient timings';
      const percent=n=>count?Math.round(n*100/count)+'%':'no samples';
      const platform=[...byPlatform].sort((a,b)=>b[1]-a[1]).slice(0,4).map(x=>x[0]+' ('+x[1]+')').join(' · ')||'None';
      analytics.replaceChildren();
      const title=document.createElement('h3');title.textContent='Practice readiness · measured outcomes only';analytics.append(title);
      const info=document.createElement('p');info.className='hint';info.textContent=
        count+' named targets; independent first foothold '+percent(foothold)+', independent first PE '+percent(pe)+
        ', clean independent replay '+percent(replays)+'. Hints used '+hints+'; unattempted '+unattempted+
        '; AD-chain practices '+ad+'. Median combined first-stage time: '+median+'. Most represented platforms: '+platform+'.';
      analytics.append(info);
      const caveat=document.createElement('p');caveat.className='hint';
      caveat.textContent='Descriptive sample analytics, not a score prediction. Historical records and duplicates can skew counts; lack of timed, evidence-complete attempts limits readiness conclusions.';
      analytics.append(caveat);
    }

  }
  function trainingDetail(r){
    const wrap=document.createElement('details');wrap.className='training-attempt';
    const summary=document.createElement('summary');summary.textContent='Stage outcomes & replay ('+r.attempts.length+' saved attempts)';wrap.append(summary);
    const historical=document.createElement('p');historical.className='hint';historical.textContent=r.historicalLabel?'Roadmap row '+r.roadmapRow+' · historical solve label: '+r.historicalLabel+'. Stage times, hints and replay results require measurement.':'Record a first attempt and a later blind replay separately.';wrap.append(historical);
    const field=(label,input)=>{const l=document.createElement('label');l.textContent=label+' ';l.append(input);wrap.append(l)};
    const platform=document.createElement('input');platform.type='text';platform.value=r.platform;platform.setAttribute('aria-label','Platform');platform.addEventListener('input',()=>{r.platform=platform.value;save();updateTrainingSummary()});field('Platform',platform);
    const options=(key,values,labels)=>{const input=document.createElement('select');input.setAttribute('aria-label',key);values.forEach(v=>{const o=document.createElement('option');o.value=v;o.textContent=labels[v]??v;o.selected=r[key]===v;input.append(o)});input.addEventListener('change',()=>{r[key]=input.value;save();updateTrainingSummary()});return input};
    field('Practice scope',options('practiceKind',['standalone','ad-chain'],{standalone:'Standalone','ad-chain':'Three-host AD rehearsal'}));
    for(const [k,label] of [['consumer','Privileged consumer / trigger'],['toolBuild','Installed tool / build'],['referenceAnchor','Reference page / anchor'],['recognitionTrigger','Recognition trigger'],['failureDiscriminator','Failure discriminator'],['adHosts','AD hosts: host | changed identity | evidence (one per line)'],['adDependencies','AD identity handoffs, DNS, clock and routes']]){
      const input=document.createElement(k==='adHosts'||k==='adDependencies'?'textarea':'input');if(input.tagName==='INPUT')input.type='text';input.value=r[k];input.setAttribute('aria-label',k);input.addEventListener('input',()=>{r[k]=input.value;save();updateTrainingSummary()});field(label,input);
    }
    [['footholdOutcome','Foothold first attempt'],['peOutcome','PE first attempt'],['replayFoothold','Foothold blind replay'],['replayPE','PE blind replay']].forEach(([k,label])=>field(label,options(k,OUTCOMES,OUTLABEL)));
    MINUTES.forEach((k,i)=>{const input=document.createElement('input');input.type='number';input.min='0';input.max='100000';input.step='0.1';input.value=r[k]??'';input.setAttribute('aria-label',k);input.addEventListener('input',()=>{r[k]=input.value===''||!input.validity.valid?null:Number(input.value);save();updateTrainingSummary()});field(['Foothold minutes','PE minutes','Replay foothold minutes','Replay PE minutes'][i],input)});
    [['hintFoothold','First foothold hint level'],['hintPE','First PE hint level'],['replayHintFoothold','Replay foothold hint level'],['replayHintPE','Replay PE hint level']].forEach(([k,label])=>field(label,options(k,['unknown','none','nudge','walkthrough'],{unknown:'Not recorded'})));
    const evidence=document.createElement('input');evidence.type='checkbox';evidence.checked=r.evidenceComplete;evidence.setAttribute('aria-label','Training evidence complete');evidence.addEventListener('change',()=>{r.evidenceComplete=evidence.checked;save();updateTrainingSummary()});field('Complete reproduction and proof evidence',evidence);
    const archive=document.createElement('button');archive.type='button';archive.className='btn';archive.textContent='Save measured attempt to history';archive.addEventListener('click',()=>{
      if(r.attempts.length>=1000){trackerStatus.textContent='History is full. Export your board before starting a new record.';return}
      r.attempts.push({...attempt(r),name:r.name,platform:r.platform,notes:r.notes,recordedAt:new Date().toISOString()});save();summary.textContent='Stage outcomes & replay ('+r.attempts.length+' saved attempts)';trackerStatus.textContent='Attempt saved. Editing current fields keeps this history; Export JSON includes every saved attempt.';
    });wrap.append(archive);return wrap;
  }
  function render() {
    const active=document.activeElement,activeRow=active?.closest('#body tr');
    const focus=activeRow?{id:activeRow.dataset.rowId,key:active.dataset.k,start:active.selectionStart,end:active.selectionEnd}:null;
    body.textContent='';
    const duplicates=duplicateRows();
    activeRows().forEach((r,i)=>{
      const tr=document.createElement('tr');tr.dataset.rowId=r.id;const isAD=r.type==='AD',exam=data.mode==='exam';
      const slotControl=isAD?'<span class="mtype">AD '+r.slot.slice(-1)+' · manual points</span>':
        '<select class="tracker-select" data-k="slot" aria-label="Exam scoring slot"><option value="">Unscored auxiliary</option>'+
        SLOTS.map((slot,index)=>'<option value="'+slot+'" '+(slot===r.slot?'selected ':'')+
        (data.rows.some(other=>other!==r&&other.slot===slot)?'disabled ':'')+'>Standalone '+(index+1)+'</option>').join('')+'</select>';
      const menu=(key,values,labels,cls)=>'<select class="tracker-select '+cls+' '+r[key]+'" data-k="'+key+'" aria-label="Target '+key+'">'+
        values.map(value=>'<option value="'+value+'" '+(value===r[key]?'selected':'')+'>'+(labels[value]??value)+'</option>').join('')+'</select>';
      const text=(key,label,placeholder)=>'<input type="text" value="'+esc(r[key])+'" data-k="'+key+'" aria-label="'+label+'" placeholder="'+placeholder+'">';
      function evidence(which,label) {
        const fields=exam?[[which,'F','Found '+label+' in the required shell'],[which+'Shot','S','Screenshot includes '+label+' and target IP'],[which+'Submit','C',label+' submitted in the control panel']]:
          [[which,'F',which==='local'?'User access confirmed':'Root or Administrator access confirmed']];
        return '<span class="evidence-steps">'+fields.map(([key,letter,title])=>'<label title="'+title+'"><input type="checkbox" data-k="'+key+'" aria-label="'+title+'" '+(r[key]?'checked ':'')+(isAD&&exam?'disabled':'')+'><span>'+letter+'</span></label>').join('')+'</span>';
      }
      const incomplete=exam&&!isAD&&((r.localSubmit&&!(r.local&&r.localShot))||(r.proofSubmit&&!(r.proof&&r.proofShot)));
      const note=duplicates.has(r.id)?'Duplicate target — unscored':incomplete?'Submitted; evidence incomplete':r.type==='Auxiliary'?'Unscored auxiliary target':'';
      tr.innerHTML='<td data-label="Machine">'+text('name','Machine name','machine')+'</td>'+
        '<td data-label="IP address">'+text('ip','IP address','10.10.x.x')+'</td>'+
        '<td data-label="Type">'+(exam?slotControl:menu('type',TYPES,{},''))+'</td>'+
        '<td data-label="Status">'+menu('status',STATUS,STLABEL,'pill')+'</td>'+
        '<td data-label="OS">'+menu('os',OS,OSLABEL,'os')+'</td>'+
        '<td data-label="Creds">'+text('creds','Credentials','user : pass')+'</td>'+
        '<td class="evidence" data-label="Local evidence">'+evidence('local','local.txt')+'</td>'+
        '<td class="evidence" data-label="Proof evidence">'+evidence('proof','proof.txt')+'</td>'+
        '<td data-label="Notes">'+text('notes','Notes','evidence, blocker, next test')+(note?'<span class="hint row-evidence-note">'+note+'</span>':'')+'</td>'+
        '<td data-label="Actions"><button type="button" class="btn remove-row" aria-label="Remove target '+(i+1)+'">Remove</button></td>';
      if(!exam)tr.querySelector('td[data-label="Notes"]').append(trainingDetail(r));
      tr.querySelectorAll('input[type=text][data-k]').forEach(input=>input.addEventListener('input',()=>{
        clearUndo();r[input.dataset.k]=input.value;save();score();updateRowHints();
      }));
      tr.querySelectorAll('input[type=checkbox][data-k]').forEach(input=>input.addEventListener('change',()=>{
        clearUndo();r[input.dataset.k]=input.checked;save();render();
      }));
      tr.querySelectorAll('select[data-k]').forEach(select=>select.addEventListener('change',()=>{
        clearUndo();
        if(select.dataset.k==='slot') {
          const wanted=select.value;
          if(wanted&&data.rows.some(other=>other!==r&&other.slot===wanted)){render();return}
          r.slot=wanted;r.type=wanted?'Standalone':'Auxiliary';
        } else r[select.dataset.k]=select.value;
        save();render();
      }));
      tr.querySelector('.remove-row').addEventListener('click',()=>{
        const mode=data.mode,removed={...r};activeRows().splice(i,1);save();render();
        setUndo('Target removed.',()=>{(mode==='training'?data.trainingRows:data.rows).splice(i,0,removed);save();if(data.mode===mode)render()});
        focusName(Math.min(i,activeRows().length-1));
      });
      body.append(tr);
    });
    score();
    if(focus) {
      const row=[...body.children].find(row=>row.dataset.rowId===focus.id);
      const control=row&&[...row.querySelectorAll('[data-k]')].find(el=>el.dataset.k===focus.key);
      if(control){control.focus({preventScroll:true});if(typeof focus.start==='number')control.setSelectionRange?.(focus.start,focus.end)}
    }
  }
  let undoAction=null,undoTimer;
  function focusName(index=0){const row=body.children[Math.max(0,index)];(row?.querySelector('[data-k="name"]')||document.getElementById('add')).focus()}
  function clearUndo(){undoAction=null;clearTimeout(undoTimer);undoButton.hidden=true;trackerStatus.textContent=''}
  function updateRowHints(){
    const duplicates=duplicateRows();
    activeRows().forEach(r=>{
      const tr=[...body.children].find(el=>el.dataset.rowId===r.id),cell=tr?.querySelector('td[data-label="Notes"]');if(!cell)return;
      const incomplete=data.mode==='exam'&&r.type!=='AD'&&((r.localSubmit&&!(r.local&&r.localShot))||(r.proofSubmit&&!(r.proof&&r.proofShot)));
      const text=data.mode==='exam'?(duplicates.has(r.id)?'Duplicate target — unscored':incomplete?'Submitted; evidence incomplete':r.type==='Auxiliary'?'Unscored auxiliary target':''):'';
      let hint=cell.querySelector('.row-evidence-note');
      if(text){if(!hint){hint=document.createElement('span');hint.className='hint row-evidence-note';cell.append(hint)}hint.textContent=text}else hint?.remove();
    });
  }
  function setUndo(message,action) {
    undoAction=action;undoButton.hidden=false;trackerStatus.textContent=message+' Undo is available for 12 seconds.';
    clearTimeout(undoTimer);undoTimer=setTimeout(()=>{const focused=document.activeElement===undoButton;clearUndo();if(focused)focusName()},12000);
  }
  undoButton.addEventListener('click',()=>{if(!undoAction)return;const action=undoAction;clearUndo();action();trackerStatus.textContent='Last change restored.';focusName()});
  adIn.value=data.adpts;adVerified.checked=data.adVerified;
  examDate.addEventListener('change',()=>{try{data.examDate=validDate(examDate.value);save();score()}catch{examDate.value=data.examDate;trackerStatus.textContent='Invalid exam date. The previous date was kept.'}});
  document.getElementById('loadRoadmap').addEventListener('click',()=>{
    const records=window.OSCP_ROADMAP;if(!Array.isArray(records)){trackerStatus.textContent='Roadmap data did not load. Existing targets were kept.';return}
    data.trainingRows=data.trainingRows.filter(r=>r.name||r.ip||r.notes||r.creds||r.platform||CONTEXT.some(k=>r[k])||r.attempts.length||METRICS.some(k=>r[k]!=='unknown')||MINUTES.some(k=>r[k]!==null)||r.local||r.proof||r.evidenceComplete||HINTS.some(k=>r[k]!=='unknown')||r.practiceKind!=='standalone'||r.status!=='none'||r.os!=='unset'||r.type!=='Machine');
    const existing=new Set(data.trainingRows.map(trainingIdentity));let added=0;
    for(const row of records){const key=row.platform.trim().toLowerCase()+'\u241f'+row.machine.trim().toLowerCase();if(existing.has(key))continue;
      const r=blank('Machine');Object.assign(r,{platform:row.platform,name:row.machine,os:row.os==='Linux'?'lin':row.os==='Windows'||row.os==='Windows AD'?'win':'unset',historicalLabel:row.solved||'Not recorded',roadmapRow:row.row,notes:'Foothold: '+(row.foothold||'Not recorded')+' | PE: '+(row.pe||'Not recorded')+' | '+(row.takeaways||'')});
      data.trainingRows.push(r);existing.add(key);added++;
    }
    save();applyMode('training');trackerStatus.textContent='Added '+added+' roadmap targets. Historical labels were retained; stage measurements and replays start as not recorded.';
  });
  adIn.addEventListener('change',()=>{
    clearUndo();data.adpts=Number(adIn.value)||0;data.adVerified=false;adVerified.checked=false;save();score();
  });
  adVerified.addEventListener('change',()=>{clearUndo();data.adVerified=adVerified.checked;save();score()});
  document.getElementById('add').addEventListener('click',()=>{
    clearUndo();
    if(data.mode==='training')data.trainingRows.push(blank('Machine'));
    else{const slot=SLOTS.find(slot=>!data.rows.some(row=>row.slot===slot))||'';data.rows.push(blank(slot?'Standalone':'Auxiliary',slot))}
    save();render();focusName(activeRows().length-1);
  });
  const examMode=document.getElementById('examMode'),trainMode=document.getElementById('trainMode');
  function applyMode(mode,persist=true) {
    data.mode=mode;document.body.classList.toggle('training',mode==='training');
    examDate.value=data.examDate;
    examMode.classList.toggle('active',mode==='exam');trainMode.classList.toggle('active',mode==='training');
    examMode.setAttribute('aria-pressed',String(mode==='exam'));trainMode.setAttribute('aria-pressed',String(mode==='training'));
    document.getElementById('add').textContent=mode==='training'?'+ Add target':'+ Add target / auxiliary';
    document.getElementById('localHead').textContent=mode==='training'?'User':'Local F / S / C';
    document.getElementById('proofHead').textContent=mode==='training'?'Root':'Proof F / S / C';
    adIn.value=data.adpts;adVerified.checked=data.adVerified;if(persist)save();render();
  }
  examMode.addEventListener('click',()=>applyMode('exam'));trainMode.addEventListener('click',()=>applyMode('training'));
  document.getElementById('reset').addEventListener('click',()=>{
    const mode=data.mode,previous=JSON.parse(JSON.stringify(data));
    if(!confirm('Clear this board and restore its default rows?'))return;
    if(mode==='training')data.trainingRows=DEFAULT().trainingRows;
    else{data.rows=DEFAULT().rows;data.adpts=0;data.adVerified=false}
    save();applyMode(mode,false);
    setUndo('Board reset.',()=>{data=previous;save();applyMode(data.mode,false)});
  });
  const emitExport=(obj,name)=>{
    const link=document.createElement('a'),url=URL.createObjectURL(new Blob([JSON.stringify(obj,null,2)],{type:'application/json'}));
    link.href=url;link.download=name;link.click();setTimeout(()=>URL.revokeObjectURL(url),1000);markBackup();
  };
  const sanitized=()=>{
    const out=JSON.parse(JSON.stringify(data));
    const clean=r=>{
      r.creds='';r.notes='';r.ip='';
      for(const key of CONTEXT)r[key]='';
      if(Array.isArray(r.attempts))for(const a of r.attempts){for(const key of CONTEXT)a[key]='';a.notes='';}
    };
    for(const r of [...out.rows,...out.trainingRows])clean(r);
    return out;
  };
  // Mask passphrase input; never persist passphrases or put them into DOM attributes.
  const askPassphrase=message=>new Promise(resolve=>{
    const dlg=document.createElement('dialog'),form=document.createElement('form');form.method='dialog';
    const label=document.createElement('label');label.textContent=message;
    const password=document.createElement('input');password.type='password';password.required=true;
    password.autocomplete='off';password.setAttribute('aria-label','Backup passphrase');
    label.append(password);form.append(label);
    const cancel=document.createElement('button');cancel.type='submit';cancel.value='cancel';cancel.textContent='Cancel';cancel.className='btn';
    const accept=document.createElement('button');accept.type='submit';accept.value='accept';accept.textContent='Confirm';accept.className='btn';
    cancel.formNoValidate=true;form.append(cancel,accept);dlg.append(form);document.body.append(dlg);
    dlg.addEventListener('close',()=>{const pass=dlg.returnValue==='accept'?password.value:null;password.value='';dlg.remove();resolve(pass);},{once:true});
    dlg.showModal();password.focus();
  });
  const toB64=bytes=>{let out='';for(let i=0;i<bytes.length;i+=16384)out+=String.fromCharCode(...bytes.subarray(i,i+16384));return btoa(out);};
  const fromB64=text=>Uint8Array.from(atob(text),char=>char.charCodeAt(0));
  const deriveKey=async(pass,salt)=>{
    const base=await crypto.subtle.importKey('raw',new TextEncoder().encode(pass),'PBKDF2',false,['deriveKey']);
    return crypto.subtle.deriveKey({name:'PBKDF2',salt,iterations:250000,hash:'SHA-256'},base,{name:'AES-GCM',length:256},false,['encrypt','decrypt']);
  };
  document.getElementById('export').addEventListener('click',()=>emitExport(sanitized(),'offsec-tracker-sanitized.json'));
  document.getElementById('exportFull').addEventListener('click',()=>{
    if(confirm('This backup contains ALL credentials and free-text notes in readable form. Export anyway?'))emitExport(data,'offsec-tracker-PLAINTEXT.json');
  });
  document.getElementById('exportEncrypted').addEventListener('click',async()=>{
    if(!globalThis.crypto?.subtle){alert('Encrypted exports require HTTPS or localhost and a browser supporting Web Crypto. Use a sanitized export instead.');return;}
    const pass=await askPassphrase('Choose a passphrase (not stored). Without it you cannot restore this backup.');
    if(pass===null)return;
    if(pass.length<12){alert('Use at least 12 characters for the backup passphrase.');return;}
    try {
      const salt=crypto.getRandomValues(new Uint8Array(16)),iv=crypto.getRandomValues(new Uint8Array(12));
      const key=await deriveKey(pass,salt);
      const encrypted=new Uint8Array(await crypto.subtle.encrypt({name:'AES-GCM',iv},key,new TextEncoder().encode(JSON.stringify(data))));
      emitExport({format:'offsec-tracker-aes-gcm-v1',kdf:'PBKDF2-SHA256',iterations:250000,salt:toB64(salt),iv:toB64(iv),ciphertext:toB64(encrypted)},'offsec-tracker-encrypted.json');
    } catch {alert('Encryption failed. No plaintext backup was created.');}
  });
  const importFile=document.getElementById('importFile');
  document.getElementById('import').addEventListener('click',()=>importFile.click());
  importFile.addEventListener('change',async()=>{
    const file=importFile.files[0];if(!file)return;
    try{
      if(file.size>14*1024*1024){alert('The backup is larger than 10 MiB. Choose a tracker export or a smaller recovery backup. The current boards were kept.');return}
      let candidate=JSON.parse(await file.text());
      if(candidate?.format==='offsec-tracker-aes-gcm-v1'){
        if(!globalThis.crypto?.subtle)throw new Error('Web Crypto unavailable');
        if(candidate.kdf!=='PBKDF2-SHA256'||candidate.iterations!==250000||
          typeof candidate.salt!=='string'||typeof candidate.iv!=='string'||typeof candidate.ciphertext!=='string')throw new Error('invalid envelope');
        const salt=fromB64(candidate.salt),iv=fromB64(candidate.iv),ct=fromB64(candidate.ciphertext);
        if(salt.length!==16||iv.length!==12||ct.length>10*1024*1024)throw new Error('invalid envelope size');
        const pass=await askPassphrase('Passphrase for encrypted tracker backup:');if(pass===null)return;
        const key=await deriveKey(pass,salt);
        candidate=JSON.parse(new TextDecoder().decode(await crypto.subtle.decrypt({name:'AES-GCM',iv},key,ct)));
      }
      if(candidate?.version===1&&candidate.values&&typeof candidate.values==='object'&&Object.hasOwn(candidate.values,KEY))candidate=JSON.parse(candidate.values[KEY]);
      const preview=normalize(candidate);
      const scored=preview.rows.filter(r=>SLOTS.includes(r.slot)).length;
      if(!confirm('Import preview: '+preview.rows.length+' exam rows ('+scored+' assigned standalone slots), '+preview.trainingRows.length+' training rows. This replaces both boards. Continue?'))return;
      const previous=JSON.parse(JSON.stringify(data));data=preview;save();applyMode(data.mode,false);
      setUndo('Tracker import applied.',()=>{data=previous;save();applyMode(data.mode,false)});
    }catch{alert('That file is not a valid tracker export. The current boards were kept.')}
    finally{importFile.value=''}
  });
  store.subscribe(KEY,value=>{
    try{data=value===null?normalize(DEFAULT()):normalize(JSON.parse(value));clearUndo();applyMode(data.mode,false);window.__navAnnounce?.('Tracker updated from another tab.')}catch{store.report(KEY,value,'Tracker data from another tab has an invalid format. The current board was kept.')}
  });
  /* Periodic backup reminder: this board lives only in this browser. */
  const BK_KEY='oscp-tracker-exported-v1',BK_INTERVAL=20*60*1000;
  const bkLast=()=>{try{return Number(store.get(BK_KEY))||0}catch{return 0}};
  const markBackup=()=>{try{store.set(BK_KEY,String(Date.now()))}catch{}const el=document.getElementById('tracker-backup-reminder');if(el)el.hidden=true};
  const bkHasData=()=>data.rows.some(r=>r.name.trim()||r.ip.trim())||data.adpts>0||data.trainingRows.some(r=>r.name.trim()||r.ip.trim());
  (function bkSetup(){
    const controls=document.querySelector('.controls');if(!controls)return;
    const el=document.createElement('div');el.className='callout warn';el.id='tracker-backup-reminder';el.hidden=true;
    el.innerHTML='<strong>Back up your board.</strong> The tracker lives only in this browser — export a copy so a cleared cache or a closed tab cannot erase your progress. <button class="btn" type="button" id="tracker-backup-now">Export JSON now</button> <button class="btn" type="button" id="tracker-backup-snooze">Remind me later</button>';
    controls.parentNode.insertBefore(el,controls);
    document.getElementById('tracker-backup-now').addEventListener('click',()=>document.getElementById('export').click());
    document.getElementById('tracker-backup-snooze').addEventListener('click',markBackup);
    if(!bkLast())markBackup();
    const check=()=>{const e=document.getElementById('tracker-backup-reminder');if(e)e.hidden=!(bkHasData()&&Date.now()-bkLast()>=BK_INTERVAL)};
    setInterval(check,60*1000);check();
  })();
  applyMode(data.mode,false);
})();

/* Exam + report-window countdown. Client-side only; start time stored per-browser. */
(() => {
  'use strict';
  const store = window.OSCPStore;
  const startBtn = document.getElementById('ec-start');
  if (!startBtn || !store) return;
  const resetBtn = document.getElementById('ec-reset');
  const times = document.getElementById('ec-times');
  const note = document.getElementById('ec-note');
  const examEl = document.getElementById('ec-exam');
  const reportEl = document.getElementById('ec-report');
  const KEY = 'examClockStart';
  const EXAM_MS = (23 * 60 + 45) * 60 * 1000;   // 23h45m
  const REPORT_MS = EXAM_MS + 24 * 60 * 60 * 1000; // + 24h to submit
  let timer = null;
  const fmt = (ms) => {
    if (ms <= 0) return '00:00:00';
    const s = Math.floor(ms / 1000);
    const h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60), x = s % 60;
    return String(h).padStart(2, '0') + ':' + String(m).padStart(2, '0') + ':' + String(x).padStart(2, '0');
  };
  function tick() {
    const raw = store.get(KEY);
    const start = raw ? Number(raw) : NaN;
    if (!raw || !isFinite(start)) { show(false); return; }
    const now = Date.now();
    const examLeft = start + EXAM_MS - now;
    const reportLeft = start + REPORT_MS - now;
    examEl.textContent = examLeft > 0 ? fmt(examLeft) : 'ENDED';
    examEl.style.color = examLeft > 0 ? (examLeft < 60 * 60 * 1000 ? 'var(--warn,#d9a441)' : '') : 'var(--bad,#e5736a)';
    reportEl.textContent = reportLeft > 0 ? fmt(reportLeft) : 'PAST DUE';
    reportEl.style.color = reportLeft > 0 ? (reportLeft < 2 * 60 * 60 * 1000 ? 'var(--warn,#d9a441)' : '') : 'var(--bad,#e5736a)';
  }
  function show(running) {
    times.hidden = !running;
    resetBtn.hidden = !running;
    startBtn.hidden = running;
    note.hidden = running;
    if (running) { tick(); if (!timer) timer = setInterval(tick, 1000); }
    else { if (timer) { clearInterval(timer); timer = null; } }
  }
  startBtn.addEventListener('click', () => {
    if (store.get(KEY) && !confirm('Restart the exam clock from now?')) return;
    store.set(KEY, String(Date.now()));
    show(true);
  });
  resetBtn.addEventListener('click', () => {
    if (!confirm('Clear the exam clock? This only affects the countdown, not your board.')) return;
    store.remove(KEY);
    show(false);
  });
  show(!!store.get(KEY));
})();
