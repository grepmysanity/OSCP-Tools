(() => {
  'use strict';
  const DATA=window.REFERENCE_RECIPES;
  if(!Array.isArray(DATA)||!window.OSCPStore||!window.REFERENCE_WORKFLOWS)return;
  const CAT={service:'Service / version → candidate',web:'Web finding → technique',linux:'Linux privesc trigger',windows:'Windows privesc trigger'};
  const EDGE={service:'var(--brass)',web:'var(--sage)',linux:'var(--sage)',windows:'var(--steel)'};
  const order=['service','web','linux','windows'];
  const EVIDENCE_KEY='recognize-evidence-v1';
  const saved=window.OSCPStore.get(EVIDENCE_KEY);
  let evidence=['fingerprint','version','prereq'].includes(saved)?saved:'fingerprint';
  let cat='all',q='',examOn=window.OSCPStore.get('examMode')==='1',previewId=null;
  const esc=s=>String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  const hl=s=>{
    s=String(s);if(!q)return esc(s);const i=s.toLowerCase().indexOf(q);
    return i<0?esc(s):esc(s.slice(0,i))+'<mark>'+esc(s.slice(i,i+q.length))+'</mark>'+esc(s.slice(i+q.length));
  };
  const scope=r=>window.REFERENCE_WORKFLOWS[r.workflow];
  const match=r=>(!examOn||scope(r)?.scope!=='beyond-exam'||r.id===previewId)&&
    (cat==='all'||r.cat===cat)&&(!q||[r.sig,r.nxt,r.gate,r.verify,r.cmd,r.src,r.expected,r.failure,r.inputs,r.implementation,r.context].join(' ').toLowerCase().includes(q));
  function render(){
    const out=document.getElementById('rx-out');out.textContent='';
    const found=DATA.map((r,i)=>[r,i]).filter(([r])=>match(r));
    const eligible=DATA.filter(r=>!examOn||scope(r)?.scope!=='beyond-exam').length;
    const previewCount=found.filter(([r])=>examOn&&r.id===previewId&&scope(r)?.scope==='beyond-exam').length;
    document.getElementById('rx-count').textContent=(found.length-previewCount)+' / '+eligible+' patterns'+(examOn?' · OSCP mode':' · full reference')+(previewCount?' · 1 training preview':'');
    order.forEach(c=>{
      const items=found.filter(([r])=>r.cat===c);if(!items.length)return;
      const group=document.createElement('div');group.className='rx-grp';
      group.innerHTML='<div class="rx-grphead"><span class="dot"></span><h2>'+esc(CAT[c])+'</h2></div>';
      group.querySelector('.dot').style.background=EDGE[c];
      items.forEach(([r,i])=>{
        const card=document.createElement('div');card.className='rx-card';card.id=r.id;
        card.style.setProperty('--edge',EDGE[c]);card.dataset.evidence=evidence;
        const workflow=scope(r);
        if(workflow){card.dataset.workflow=r.workflow;card.dataset.scope=workflow.scope}
        if(examOn&&r.id===previewId)card.dataset.examPreview='';
        const badge=r.impact==='State-changing workflow'?'<a class="tag danger" href="tools.html#remediation">⚠ WORKFLOW CHANGES STATE</a> ':'<span class="tag care">'+esc(r.impact)+'</span> ';
        const copyLabel=r.copy_kind==='sketch'?'Workflow sketch':r.copy_kind==='implementation'?'Implementation template · select the actual file':'Command template';
        const scopeBadge=workflow?'<span class="tag advanced" title="'+esc(workflow.reason)+'">'+esc(workflow.label)+'</span> ':'';
        const sources=[...(r.url?[{label:r.src||'source',url:r.url}]:[]),...(r.sources||[])];
        const sourceHTML=sources.map(s=>'<a href="'+esc(s.url)+'" target="_blank" rel="noopener" aria-label="'+esc(s.label)+' (opens in new tab)">'+esc(s.label)+'</a>').join(' · ');
        const provenance='<div class="rx-source">'+sourceHTML+(r.reviewed?' · Source checked '+esc(r.reviewed):'')+
          '<br><span class="note">'+esc(r.verification)+' · Context: '+(r.shell==='bash'?'Bash; optional safe exports':'template; edit literal placeholders for the stated interpreter')+'</span></div>';
        const next=evidence==='fingerprint'?'Confirm the installed version and build before choosing this technique.':
          evidence==='version'?'Check the required configuration and rights. A matching version alone is insufficient.':
          'Run the verification check and save its result before adapting the command.';
        card.innerHTML='<div class="rx-sig">'+scopeBadge+badge+hl(r.sig)+'</div><div class="rx-nxt">'+hl(r.nxt)+'</div>'+
          '<div class="rx-next"><b>Next</b> '+esc(next)+'</div>'+
          '<div class="rx-meta gate"><b>Requires</b> '+hl(r.gate||'Confirm exact build/configuration and prerequisites.')+'</div>'+
          '<div class="rx-meta verify"><b>Verify</b> '+hl(r.verify||'Prefer a minimal harmless check first.')+'</div>'+
          '<p class="rx-workflow"><a href="'+esc(r.guide)+'">Open the local workflow</a></p>'+
          '<details class="rx-contract"><summary>Expected result, failures and implementation</summary>'+
          '<p><strong>Expected:</strong> '+hl(r.expected)+'</p>'+
          '<p><strong>If it fails:</strong> '+hl(r.failure)+'</p>'+
          '<p><strong>Inputs:</strong> '+hl(r.inputs)+'</p>'+
          '<p><strong>Execution context:</strong> '+hl(r.context)+'</p>'+
          '<p><strong>Implementation:</strong> '+hl(r.implementation)+'</p>'+
          '<p><strong>Source role:</strong> '+esc(r.source_role)+'</p>'+
          '<p class="note">'+esc(r.evidence_status)+'</p>'+
          '<a href="'+esc(r.guide)+'">Follow the local workflow</a></details>'+
          provenance+'<p class="command-context">'+esc(copyLabel)+'</p><pre tabindex="0" role="group" aria-label="Command template; scroll to read"><button class="rx-copy" type="button" data-i="'+i+'">copy</button><code>'+esc(r.cmd)+'</code></pre>';
        group.appendChild(card);
      });
      out.appendChild(group);
    });
    if(!found.length){
      const empty=document.createElement('div');empty.className='rx-empty';
      empty.textContent='No pattern matches this view. Try a product name or change the reference scope.';out.appendChild(empty);
    }
    if(examOn&&previewId){
      const preview=document.getElementById(previewId);
      if(preview)window.__previewExamTopic?.(preview);
    }
  }
  document.getElementById('rx-q').addEventListener('input',e=>{q=e.target.value.trim().toLowerCase();render()});
  document.getElementById('rx-chips').addEventListener('click',e=>{
    const button=e.target.closest('button');if(!button)return;cat=button.dataset.c;
    [...button.parentElement.children].forEach(x=>x.setAttribute('aria-pressed',String(x===button)));render();
  });
  const evidenceBox=document.getElementById('rx-evidence');
  const syncEvidenceButtons=()=>evidenceBox.querySelectorAll('button[data-e]').forEach(b=>b.setAttribute('aria-pressed',String(b.dataset.e===evidence)));
  evidenceBox.addEventListener('click',e=>{
    const button=e.target.closest('button[data-e]');if(!button)return;evidence=button.dataset.e;
    window.OSCPStore.set(EVIDENCE_KEY,evidence);syncEvidenceButtons();render();
    window.__navAnnounce?.('Reading prompt for your current finding: '+button.textContent.trim()+'.');
  });
  syncEvidenceButtons();
  window.OSCPStore.subscribe(EVIDENCE_KEY,value=>{evidence=['fingerprint','version','prereq'].includes(value)?value:'fingerprint';syncEvidenceButtons();render()});
  document.getElementById('rx-out').addEventListener('click',e=>{
    const button=e.target.closest('.rx-copy');if(!button)return;
    const recipe=DATA[Number(button.dataset.i)];
    const value=window.__fillApply?.(recipe.cmd,{shell:recipe.shell})??recipe.cmd;
    window.__copyText(value,button,button.closest('pre'),'Command copied; verify its gate and execution context.');
  });
  window.addEventListener('exam-preview-close',()=>{previewId=null;render()});
  window.addEventListener('exam-mode-sync',e=>{examOn=Boolean(e.detail.on);previewId=null;render()});
  window.__ensureDynamicTarget=id=>{
    const recipe=DATA.find(r=>r.id===id);if(!recipe)return null;
    if(examOn&&scope(recipe)?.scope==='beyond-exam'){
      previewId=id;
    }
    cat='all';q='';document.getElementById('rx-q').value='';
    [...document.getElementById('rx-chips').children].forEach(x=>x.setAttribute('aria-pressed',String(x.dataset.c==='all')));
    render();return document.getElementById(id);
  };
  render();
})();
