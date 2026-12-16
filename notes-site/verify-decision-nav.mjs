// Source-level task-menu behavior; no DOM, browser or security tools are used.
import fs from 'node:fs';
import vm from 'node:vm';
import assert from 'node:assert/strict';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
const root=path.dirname(fileURLToPath(import.meta.url));
const source=fs.readFileSync(path.join(root,'navigation.js'),'utf8');
const helpers=source.split('// BEGIN DECISION NAV HELPERS')[1].split('\n').slice(1).join('\n').split('// END DECISION NAV HELPERS')[0];
const context=vm.createContext({window:{}});
vm.runInContext(fs.readFileSync(path.join(root,'sitemap.js'),'utf8'),context);
vm.runInContext(helpers+'\nwindow.taskNavChoices=taskNavChoices;window.taskTabChoices=taskTabChoices;',context);
const site=context.window.REFERENCE_SITE;
const nav=(file,focus=true,catalog=site)=>context.window.taskNavChoices(catalog,file,focus);
const tabs=(file,focus=true,classify,catalog=site)=>context.window.taskTabChoices(catalog,file,focus,classify);
const files=site.groups.flatMap(g=>g.pages.map(p=>p.file));
const checks=[];
for(const file of files){
 const active=nav(file).filter(item=>item.current);
 assert.equal(active.length,1,`Exactly one current menu for ${file}`);
 const choices=tabs(file);
 assert.ok(choices.some(item=>item.file===file),`Current page remains accessible: ${file}`);
 assert.equal(new Set(choices.map(p=>p.file)).size,choices.length);
 const group=site.groups.find(g=>g.pages.some(p=>p.file===file));
 if(['exam','cards','enumerate','web','exploit','ad'].includes(group.id))assert.ok(choices.length<=4,`Core tabs stay short: ${file}`);
 if(group.id!=='cards')assert.deepEqual(Array.from(tabs(file,false),p=>p.file),Array.from(group.pages,p=>p.file));
}
checks.push('Every catalog page retains one current menu and its current tab; core tabs have at most four choices.');
for(const [file,label] of [['web-card.html','Web'],['ad-creds-card.html','AD'],['host-creds-card.html','Host'],['lpe-card.html','Host'],['quick-cards.html','Cards']])
 assert.equal(nav(file).find(item=>item.current).label,label);
assert.deepEqual(Array.from(tabs('database-card.html'),item=>item.file),['quick-cards.html','database-card.html']);
checks.push('Explicit card contexts override the generic card group; the picker remains reachable.');
assert.deepEqual(Array.from(tabs('script-workflows.html',true,()=> 'study'),item=>item.file),['script-workflows.html']);
const missing=structuredClone(site);delete missing.focusNav;delete missing.taskTabs;delete missing.primaryTabs;
assert.ok(nav('script-workflows.html',true,missing).some(item=>item.current));
assert.equal(tabs('script-workflows.html',true,undefined,missing).length,11);
assert.equal(tabs('unlisted-fixture.html').length,0);
checks.push('Missing configuration falls back to the complete group; classification cannot hide the current page.');
const extended=structuredClone(site);
extended.groups.find(g=>g.id==='study').pages.push({file:'additional-study-fixture.html',label:'Additional study'});
assert.equal(nav('additional-study-fixture.html',true,extended).filter(item=>item.current).length,1);
assert.ok(tabs('additional-study-fixture.html',true,()=> 'study',extended).some(item=>item.file==='additional-study-fixture.html'));
checks.push('Dynamically appended study pages retain a current menu and tab.');
console.log(JSON.stringify({status:'PASS',catalogPages:files.length,checks},null,2));
