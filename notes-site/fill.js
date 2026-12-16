/* Preserve values separately from syntax; never interpolate them into a script. */
(() => {
  'use strict';
  if(document.querySelector('main[data-no-fill]'))return;
  const KEY='oscp-fill-v1',FLAG='oscp-fill-oncopy',store=window.OSCPStore;
  const VARS=[
    ['IP','IP','target IP',false],['TGT','TGT','second target',false],
    ['DC','DC','domain controller',false],['LHOST','LHOST','your callback IP',false],
    ['LPORT','LPORT','callback port',false],['U','USER','username',false],
    ['P','PASS','password',true],['DOMAIN','DOMAIN','AD domain',false],
    ['NTHASH','NTHASH','NT hash',true]
  ];
  const validValues=v=>v&&typeof v==='object'&&!Array.isArray(v)&&Object.values(v).every(x=>typeof x==='string');
  const knownValues=v=>Object.fromEntries(VARS.filter(([k])=>typeof v[k]==='string').map(([k])=>[k,v[k]]));
  if(!/recognize\.html$/.test(location.pathname)&&![...document.querySelectorAll('code')].some(c=>/\$(?:\{)?(?:IP|TGT|DC|LHOST|LPORT|U|P|DOMAIN|DOM|NTHASH)\b/.test(c.textContent)))return;
  let vals=knownValues(store.json(KEY,{},validValues));
  let onCopy=store.get(FLAG)==='1';
  const announce=m=>window.__navAnnounce?.(m);
  const bar=document.createElement('details');bar.className='fill-bar';bar.dataset.layoutUi='';
  bar.innerHTML='<summary><span class="fill-lbl">Vars</span><span class="fill-summary"></span><span class="fill-edit">Edit</span></summary><div class="fill-editor"><div class="fill-grid">'+
    VARS.map(([k,ph,aria,secret])=>'<label><span>'+ph+'</span><input class="fill-in" data-k="'+k+'" type="'+(secret?'password':'text')+'" placeholder="'+ph+'" aria-label="'+aria+'" autocomplete="off" spellcheck="false"></label>').join('')+
    '</div><div class="fill-actions"><button type="button" class="btn fill-export">Copy Bash exports</button>'+
    '<label class="fill-oncopy" title="Include safely quoted exports with marked Bash blocks; other contexts stay verbatim"><input type="checkbox"> Bash vars on copy</label>'+
    '<button type="button" class="btn fill-reveal" aria-pressed="false">Reveal secrets</button><button type="button" class="btn fill-clear">Clear</button></div>'+
    '<p class="hint">Values are preserved exactly. Bash setup keeps variable references in the command. Literal placeholders and other interpreters need their own context; those templates copy verbatim.</p></div>';
  bar.querySelectorAll('.fill-in').forEach(input=>{input.value=vals[input.dataset.k]??''});
  bar.querySelector('.fill-oncopy input').checked=onCopy;
  const main=document.querySelector('main'),anchor=document.querySelector('[data-fill-mount]')||document.querySelector('.jump-toolbar')||main?.querySelector('.mini-nav')||main?.querySelector('.lede')||main?.querySelector('h1');
  if(anchor)anchor.insertAdjacentElement('afterend',bar);else main?.prepend(bar);
  function fire(){
    window.__fillValues={...vals};
    const set=VARS.filter(([k])=>vals[k]!==undefined&&vals[k]!=='').map(([,ph])=>ph);
    bar.querySelector('.fill-summary').textContent=set.length?set.slice(0,4).map(n=>n+' ✓').join(' · ')+(set.length>4?' · +'+(set.length-4):''):'none set';
    document.dispatchEvent(new CustomEvent('fill:change',{detail:{...vals}}));
  }
  const quote=value=>"'"+String(value).replace(/'/g,"'\\''")+"'";
  function exportsFor(text){
    const aliases={DOM:'DOMAIN',USER:'U',PASS:'P'};
    const names=text===undefined?VARS.map(([k])=>k):[...new Set([...text.matchAll(/\$(?:\{([A-Z][A-Z0-9_]*)\}|([A-Z][A-Z0-9_]*))/g)].map(m=>m[1]||m[2]))];
    const entries=names.map(name=>[name,vals[aliases[name]||name]]).filter(([,v])=>v!==undefined&&v!=='');
    return entries.length?'export '+entries.map(([k,v])=>k+'='+quote(v)).join(' '):'';
  }
  window.__fillApply=(text,context={})=>{
    if(!onCopy||context.shell!=='bash'||context.mixed||context.sketch)return text;
    const setup=exportsFor(text);return setup?setup+'\n'+text:text;
  };
  window.__fillIsEnabled=()=>onCopy;
  bar.addEventListener('input',event=>{
    const input=event.target.closest('.fill-in');if(!input)return;
    if(input.value!=='')vals[input.dataset.k]=input.value;else delete vals[input.dataset.k];
    store.set(KEY,JSON.stringify(vals));fire();
  });
  bar.querySelector('.fill-oncopy input').addEventListener('change',event=>{
    onCopy=event.target.checked;store.set(FLAG,onCopy?'1':'0');
    announce(onCopy?'Bash copies include safely quoted variable setup. Other contexts copy the exact template.':'All copies use exact template text.');
  });
  bar.querySelector('.fill-reveal').addEventListener('click',event=>{
    const reveal=event.currentTarget.getAttribute('aria-pressed')!=='true';
    event.currentTarget.setAttribute('aria-pressed',String(reveal));event.currentTarget.textContent=reveal?'Hide secrets':'Reveal secrets';
    bar.querySelectorAll('[data-k="P"],[data-k="NTHASH"]').forEach(input=>{input.type=reveal?'text':'password'});
  });
  bar.querySelector('.fill-export').addEventListener('click',event=>{
    const line=exportsFor();if(!line){announce('Enter at least one value first.');return}
    window.__copyText(line,event.currentTarget,bar,'Bash exports copied; values remain literal shell arguments.');
  });
  bar.querySelector('.fill-clear').addEventListener('click',()=>{
    vals={};const saved=store.set(KEY,JSON.stringify(vals));bar.querySelectorAll('.fill-in').forEach(input=>{input.value=''});fire();announce(saved?'Engagement values cleared.':'Values cleared in this page; browser saving needs attention.');
  });
  store.subscribe(KEY,()=>{
    vals=knownValues(store.json(KEY,{},validValues));
    bar.querySelectorAll('.fill-in').forEach(input=>{const next=vals[input.dataset.k]??'';if(input.value!==next)input.value=next});fire();
  });
  store.subscribe(FLAG,value=>{onCopy=value==='1';bar.querySelector('.fill-oncopy input').checked=onCopy});
  fire();
})();
