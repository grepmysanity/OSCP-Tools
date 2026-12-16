const modeButtons=[...document.querySelectorAll('[data-mode-target]')];
modeButtons.forEach(button=>button.addEventListener('click',()=>{
  const target=button.dataset.modeTarget;
  modeButtons.forEach(item=>item.classList.toggle('active',item===button));
  document.querySelectorAll('.mode-panel').forEach(panel=>{panel.hidden=panel.id!==target});
}));

const searchBox=document.querySelector('input[type="search"]#q');
if(searchBox){
  document.addEventListener('keydown',event=>{
    const editing=/input|textarea|select/i.test(document.activeElement.tagName)||document.activeElement.isContentEditable;
    if(event.key==='/'&&!searchBox.disabled&&!editing&&!event.defaultPrevented&&!event.ctrlKey&&!event.metaKey&&!event.altKey){
      event.preventDefault();searchBox.focus();searchBox.select();
    }
    if(event.key==='Escape'&&document.activeElement===searchBox){
      searchBox.value='';searchBox.blur();
      searchBox.dispatchEvent(new Event('input',{bubbles:true}));
    }
  });
}

const webDetailButton=document.querySelector('[data-toggle-web-details]');
if(webDetailButton){
  const drawers=[...document.querySelectorAll('details.test-drawer')];
  const syncDetailButton=()=>{
    const allOpen=drawers.length>0&&drawers.every(drawer=>drawer.open);
    webDetailButton.setAttribute('aria-pressed',String(allOpen));
    webDetailButton.textContent=allOpen?'Close all detailed tests':'Open all detailed tests';
  };
  webDetailButton.addEventListener('click',()=>{
    const open=!drawers.every(drawer=>drawer.open);
    drawers.forEach(drawer=>{drawer.open=open});
    syncDetailButton();
  });
  drawers.forEach(drawer=>drawer.addEventListener('toggle',syncDetailButton));
  syncDetailButton();
}

const transferPicker=document.querySelector('.transfer-picker');
if(transferPicker){
  const recipes=[...document.querySelectorAll('.transfer-recipe')];
  const methodMap={
    'nav-read-only-http-download-server':['windows linux','to-target','http','shell webshell'],
    'nav-authenticated-upload-receiver':['windows linux','from-target','http','shell webshell'],
    'nav-authenticated-smb-share':['windows','to-target from-target','smb','shell creds'],
    'nav-raw-one-file-receiver':['windows linux','from-target','raw','shell webshell'],
    'nav-penelope-transfer-helpers':['windows linux','to-target from-target','http manual','shell'],
    'nav-http-with-built-in-clients':['windows','to-target','http','shell webshell'],
    'nav-smb-copy-from-kali':['windows','to-target','smb','shell creds'],
    'nav-small-file-through-base64':['windows','to-target','manual','shell webshell'],
    'nav-certutil-fallback':['windows','to-target','http','shell webshell'],
    'nav-http-multipart-upload':['windows','from-target','http','shell webshell'],
    'nav-copy-into-the-kali-smb-share':['windows','from-target','smb','shell creds'],
    'nav-raw-tcp-stream':['windows','from-target','raw','shell'],
    'nav-small-text-or-binary-through-command-output':['windows','from-target','manual','shell webshell'],
    'nav-http-download-fallbacks':['linux','to-target','http','shell webshell'],
    'nav-scp-from-kali':['linux','to-target','ssh','creds'],
    'nav-ftp-client-when-the-service-already-exists':['linux','to-target','ftp','shell creds'],
    'nav-small-file-through-base64-2':['linux','to-target','manual','shell webshell'],
    'nav-authenticated-http-upload':['linux','from-target','http','shell webshell'],
    'nav-scp-back-to-kali':['linux','from-target','ssh','creds'],
    'nav-stream-a-file-or-directory':['linux','from-target','raw','shell'],
    'nav-netexec-smb':['windows','to-target from-target','smb','creds'],
    'nav-netexec-mssql':['windows','to-target from-target','mssql','creds'],
    'nav-winrm-and-ssh-clients':['windows linux','to-target from-target','winrm ssh','creds'],
    'nav-windows-windows-over-an-existing-smb-path':['windows','host-host','smb','shell creds'],
    'nav-linux-linux-over-ssh':['linux','host-host','ssh','creds'],
    'nav-raw-relay-when-one-side-cannot-listen':['windows linux','host-host','raw','shell']
  };
  Object.entries(methodMap).forEach(([id,facets])=>{
    const anchor=document.getElementById(id);
    if(!anchor)return;
    const start=anchor.closest('details')||anchor;
    if(start.closest('.transfer-method'))return;
    const unit=document.createElement('div');unit.className='transfer-method';
    ['os','direction','channel','access'].forEach((key,index)=>{unit.dataset[key]=facets[index]});
    start.before(unit);unit.append(start);
    if(start.tagName!=='DETAILS'){
      let next=unit.nextSibling;
      while(next&&!(next.nodeType===1&&(/^(H2|H3|DETAILS)$/.test(next.tagName)))){
        const current=next;next=next.nextSibling;unit.append(current);
      }
    }
  });
  const pinned=new Set(['prepare','verify','failures']);
  recipes.forEach(recipe=>recipe.classList.toggle('transfer-pinned',pinned.has(recipe.id)));
  const units=[...document.querySelectorAll('.transfer-method')];
  const constrained=document.querySelector('#constrained');
  if(constrained){constrained.classList.add('transfer-method');units.push(constrained)}
  const controls={
    os:document.querySelector('#transferOs'),
    direction:document.querySelector('#transferDirection'),
    channel:document.querySelector('#transferChannel'),
    access:document.querySelector('#transferAccess')
  };
  const tally=document.querySelector('#transferTally');
  const empty=document.querySelector('#transferEmpty');
  const values=(recipe,key)=>(recipe.dataset[key]||'').split(/\s+/);
  const refresh=()=>{
    const query=(searchBox?.value||'').trim().toLowerCase();
    let shown=0;
    units.forEach(recipe=>{
      const facets=Object.entries(controls).every(([key,control])=>
        !control||control.value==='all'||values(recipe,key).includes(control.value));
      const text=!query||recipe.textContent.toLowerCase().includes(query);
      const visible=facets&&text;
      recipe.classList.toggle('filtered-out',!visible);
      shown+=visible?1:0;
    });
    recipes.forEach(section=>{
      if(section.classList.contains('transfer-pinned')){section.classList.remove('filtered-out');return}
      const methods=[...section.querySelectorAll(':scope > .transfer-method')];
      if(methods.length)section.classList.toggle('filtered-out',methods.every(method=>method.classList.contains('filtered-out')));
    });
    const active=Boolean(query)||Object.values(controls).some(c=>c&&c.value!=='all');
    window.__filterReveal?.(active,units.filter(unit=>!unit.classList.contains('filtered-out')));
    if(tally)tally.innerHTML=`<b>${shown}</b> of ${units.length} methods · preparation and verification stay visible`;
    if(empty)empty.hidden=shown!==0;
  };
  Object.values(controls).forEach(control=>control?.addEventListener('change',refresh));
  searchBox?.addEventListener('input',refresh);
  document.querySelector('#transferReset')?.addEventListener('click',()=>{
    Object.values(controls).forEach(control=>{if(control)control.value='all'});
    if(searchBox)searchBox.value='';
    refresh();
    const reducedMotion = window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;
    document.querySelector('#picker-title')?.scrollIntoView({behavior:reducedMotion?'auto':'smooth',block:'start'});
  });
  refresh();
}
window.__referenceControlsReady=true;
