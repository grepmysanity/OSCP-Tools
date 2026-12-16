// Mandatory concise Chromium acceptance test for GitHub Pages deployment.
// Never connects to a remote lab or executes exploit code.
import {chromium} from 'playwright';
import http from 'node:http';
import fs from 'node:fs/promises';
import path from 'node:path';
import assert from 'node:assert/strict';
const sourceRoot=path.dirname(new URL(import.meta.url).pathname);
// Test the actual Pages distribution when OSCP_SMOKE_ROOT=public is set.
const root=process.env.OSCP_SMOKE_ROOT ? path.resolve(sourceRoot,process.env.OSCP_SMOKE_ROOT) : sourceRoot;
const server=http.createServer(async(req,res)=>{
 try {const name=decodeURIComponent(new URL(req.url,'http://localhost').pathname);const f=path.resolve(root,'.'+(name==='/'?'/index.html':name));
  if(!f.startsWith(root+path.sep))throw Error('bad path');
  const data=await fs.readFile(f);res.setHeader('Content-Type',({'.html':'text/html','.js':'text/javascript','.css':'text/css','.json':'application/json'})[path.extname(f)]||'text/plain');res.end(data);
 }catch{res.statusCode=404;res.end('not found');}
});
await new Promise(ok=>server.listen(0,'127.0.0.1',ok));
const url='http://127.0.0.1:'+server.address().port;
const browser=await chromium.launch({args:['--no-sandbox']});
const ctx=await browser.newContext({viewport:{width:390,height:844}});
const page=await ctx.newPage(),errors=[];
page.on('pageerror',e=>errors.push(e.message));
try{
 const goto=async name=>{await page.goto(url+'/'+name);await page.waitForFunction(()=>window.__referenceNavigationReady===true);};
 await goto('index.html');
 assert.ok(await page.locator('#main-content').isVisible());
 assert.equal(await page.evaluate(()=>Boolean(window.REFERENCE_SEARCH)),false,'Full text must not load merely on navigation');
 await page.locator('[data-open-search]').click();
 await page.waitForFunction(()=>window.REFERENCE_FAST_SEARCH?.length>3000);
 assert.equal(await page.evaluate(()=>Boolean(window.REFERENCE_SEARCH)),false,'Full index loaded without a query');
 await page.locator('#site-query').fill('Kerberos');
 await page.waitForFunction(()=>window.REFERENCE_SEARCH?.length>3000);
 assert.ok(await page.locator('.search-result').count()>0,'Search should return full-text matches');
 await goto('diagnostic-hub.html');
 await page.locator('#diagQuery').fill('KRB_AP_ERR_SKEW');
 assert.ok(await page.locator('#diagnosticTable tbody tr:not([hidden])').count()===1,'Exact diagnostic did not filter');
 await goto('oscp-command-quickcheck.html');
 assert.ok(await page.getByText('PROHIBITED',{exact:true}).count()>0,'Restricted classes must be visible');
 await goto('tracker.html');
 await page.waitForSelector('#passmsg');
 assert.match(await page.locator('#passmsg').innerText(),/70\/100/);
 await page.locator('#examDate').fill('2026-12-02');await page.locator('#examDate').press('Tab');
 assert.match(await page.locator('#passmsg').innerText(),/scaled scoring/);
 assert.ok(await page.locator('#exportEncrypted').isVisible());
 await goto('offline-use.html');
 assert.ok(await page.locator('#offlineInstall').isVisible());
 assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+2),'Mobile overflow');
 assert.deepEqual(errors,[],'Browser exceptions');
 console.log('PASS mandatory browser acceptance: responsive navigation, lightweight/full search, exact diagnostics, restricted visibility, exam scoring and backups, offline UI');
}finally{await ctx.close();await browser.close();await new Promise(done=>server.close(done));}
