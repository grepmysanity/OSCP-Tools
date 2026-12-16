/* Compute copy text once; clipboard and fallback receive identical bytes. */
(() => {
  'use strict';
  // Retained examples remain readable; Copy carries the correction, never stale commands.
  const referenceCopy=(raw,meta)=>[
    'Historical reference: '+(meta.dataset.correction||'Use the current procedure.'),
    'Current procedure: '+(meta.dataset.currentRoute||'see the surrounding section'),
    'The original example remains on the page for inspection.'
  ].join('\n');
  const status=document.createElement('p');status.className='copy-feedback';
  status.setAttribute('role','status');status.setAttribute('aria-live','polite');document.body.append(status);
  const notify=m=>{if(window.__navAnnounce)window.__navAnnounce(m);else status.textContent=m};
  const resets=new WeakMap();
  window.__copyText=async(value,button,container,success='Command copied.')=>{
    if(button.dataset.copyPending!==undefined)return;
    const label=button.dataset.defaultLabel||button.textContent;button.dataset.defaultLabel=label;
    const hadFocus=document.activeElement===button;
    clearTimeout(resets.get(button));button.dataset.copyPending='';button.disabled=true;
    try{
      if(!navigator.clipboard?.writeText)throw new Error('Clipboard unavailable');
      await navigator.clipboard.writeText(value);button.textContent='copied';notify(success);
      container?.querySelector('.copy-fallback')?.remove();
      container?.querySelector('.copy-manual-note')?.remove();
    }catch{
      let field=container?.querySelector('.copy-fallback');
      if(!field){field=document.createElement('textarea');field.className='copy-fallback';field.readOnly=true;field.setAttribute('aria-label','Exact copy text; copy manually');(container||button.parentElement).append(field)}
      let note=field.parentElement.querySelector('.copy-manual-note');
      if(!note){note=document.createElement('p');note.className='note copy-manual-note';note.style.whiteSpace='normal';note.setAttribute('role','status');field.before(note)}
      note.textContent='Clipboard unavailable. Select and copy the exact text in the field below.';
      field.value=value;field.hidden=false;field.focus();field.select();button.textContent='selected';
    }
    delete button.dataset.copyPending;button.disabled=false;
    if(hadFocus&&document.activeElement===document.body&&button.isConnected)button.focus({preventScroll:true});
    resets.set(button,setTimeout(()=>{if(button.isConnected)button.textContent=label},1800));
  };
  const detect=code=>{
    const value=code.textContent,labels=[];
    const add=v=>{if(!labels.includes(v))labels.push(v)};
    if(/\b(?:nxc|netexec|impacket-|nmap|ffuf|gobuster|hashcat|john|searchsploit|evil-winrm|xfreerdp|smbclient)\b/i.test(value))add('Kali / operator shell');
    if(/(?:^|\n)\s*(?:#.*(?:linux|target)|sudo\b|uname\b|id\b|cat \/(?:etc|proc)\/|find \/)/im.test(value))add('Linux / Unix shell');
    if(/\b(?:powershell(?:\.exe)?|Invoke-|Get-(?:ChildItem|Content|LocalUser|Acl)|Set-|New-Object|\$env:)/i.test(value))add('Windows PowerShell');
    if(/(?:^|\n)\s*(?:REM\b|cmd(?:\.exe)?\b)|%[A-Z][A-Z0-9_]*%|\bwhoami\s+\/priv\b/i.test(value))add('Windows CMD');
    if(/\b(?:sekurlsa::|lsadump::|token::|privilege::|mimikatz\s+#|meterpreter\s*>|beacon\s*>)/i.test(value))add('Tool console');
    return labels.length?labels:['Check the section heading'];
  };
  document.querySelectorAll('pre').forEach(pre=>{
    const code=pre.querySelector(':scope > code'),button=pre.querySelector(':scope > button.copy');
    if(!code||!button)return;
    const contextNode=pre.previousElementSibling?.classList.contains('command-context')?pre.previousElementSibling:null;
    const explicit=contextNode?contextNode.textContent.trim():'';
    const shellLabels={bash:'Bash',powershell:'Windows PowerShell',cmd:'Windows CMD',console:'Tool console'};
    const contexts=explicit?[explicit]:shellLabels[pre.dataset.copyShell]?[shellLabels[pre.dataset.copyShell]]:detect(code),mixed=pre.dataset.copyKind==='mixed'||/mixed|console.*shell|shell.*console/i.test(explicit)||contexts.length>1;
    const sketch=pre.dataset.copyKind==='sketch';
    const historical=pre.closest('[data-content-status="historical"]');
    const meta=document.createElement('div');meta.className='command-meta'+(mixed?' mixed':'')+(sketch?' sketch':'');
    const tag=document.createElement('span');tag.textContent=sketch?'Workflow sketch':mixed?'Mixed block':'Run from';
    const label=document.createElement('b');label.textContent=contexts.join(' · ');meta.append(tag,label);
    if(sketch){const note=document.createElement('em');note.textContent='Explanation/template; not a runnable command.';meta.append(note)}
    if(mixed){const note=document.createElement('em');note.textContent='Run each part in its named context.';meta.append(note)}
    if(historical){const note=document.createElement('em');note.textContent=historical.dataset.correction+' Copy sends the correction and current route; inspect the retained code here.';meta.append(note)}
    pre.before(meta);meta.append(button);button.type='button';button.textContent=historical?'copy correction':sketch?'copy sketch':mixed?'copy mixed block':'copy block';button.dataset.defaultLabel=button.textContent;
    // Keep the native label in the source, and display it once after enhancement.
    // Interactive context links remain visible and usable in their original place.
    if(explicit&&!contextNode.querySelector('a,button,input,select,textarea,details'))contextNode.hidden=true;
    button.setAttribute('aria-label',historical?'Copy the correction and current procedure link; original commands stay on the page.':button.textContent+'. Copies every line, including comments.');
    button.title=historical?'Copies the correction and current route, not the earlier command.':'Copies every line. Marked Bash blocks may include safely quoted variable setup.';
    button.addEventListener('click',()=>{
      const raw=code.textContent,text=historical?referenceCopy(raw,historical):window.__fillApply?window.__fillApply(raw,{shell:pre.dataset.copyShell,mixed,sketch}):raw;
      window.__copyText(text,button,pre,historical?'Correction and current procedure link copied.':text!==raw?'Bash setup and command copied; variables stay separate from syntax.':mixed?'Mixed block copied. Run each part in its named context.':'Exact command template copied.');
    });
  });
})();
