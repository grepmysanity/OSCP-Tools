/* Pure transforms extracted from the actual handlers; no DOM/browser emulation. */
const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict');
const copy=fs.readFileSync('copy.js','utf8'),nav=fs.readFileSync('navigation.js','utf8'),resilience=fs.readFileSync('resilience.js','utf8');
const definition=copy.slice(copy.indexOf('  const referenceCopy='),copy.indexOf('  const status='));
const historical={dataset:{correction:'Restore the captured value, not a stock VSS path.',currentRoute:'privesc.html#selected-service-state'}};
const raw='sc.exe config VSS binPath= "C:\\stock.exe"\nsecond line\n';
const a={raw,historical};vm.runInNewContext(definition+'result=referenceCopy(raw,historical);',a);
for(const source of [nav,resilience]){
 const valueLine=source.split('\n').find(line=>line.includes('const value=historical?'));
 const b={raw,historical};vm.runInNewContext(valueLine+'result=value;',b);
 assert.equal(a.result,b.result);
}
assert.ok(!a.result.includes('sc.exe'));
assert.ok(a.result.includes(historical.dataset.correction));assert.ok(a.result.includes(historical.dataset.currentRoute));
// The actual snippet path must not truncate the correction to a historical hit.
const snippet=nav.slice(nav.indexOf('      let text = item.text;'),nav.indexOf('      highlighted(snippet,text,terms);'));
const record={title:'Earlier group example',text:'Earlier group example '+('filler '.repeat(80))+'Over WinRM the token is already elevated',contentStatus:'historical',correction:historical.dataset.correction};
const c={item:record,review:false,crumb:{textContent:''},normal:s=>s.toLowerCase(),terms:['already elevated']};
vm.runInNewContext(snippet+'result=text;',c);
assert.equal(c.result,'Correction: '+historical.dataset.correction);assert.match(c.crumb.textContent,/Historical reference/);
console.log('Reference copy/snippet transforms: PASS (not a browser test).');
