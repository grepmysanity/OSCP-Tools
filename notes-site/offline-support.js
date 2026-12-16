(() => { 'use strict';
 const install=document.getElementById('offlineInstall'),refresh=document.getElementById('offlineRefresh'),clear=document.getElementById('offlineClear'),status=document.getElementById('offlineStatus');
 if(!install||!status)return;
 const ready=()=>('serviceWorker' in navigator)&&(location.protocol==='https:'||location.hostname==='localhost'||location.hostname==='127.0.0.1');
 async function populate(){
  if(!ready()){status.textContent='Browser offline caching requires HTTPS/localhost and Service Worker support. The extracted ZIP works offline.';return;}
  const reg=await navigator.serviceWorker.register('sw.js',{scope:'./'});
  await navigator.serviceWorker.ready;
  const worker=reg.active||reg.waiting||reg.installing;
  const response=await fetch('offline-manifest.json',{cache:'no-store'});
  if(!response.ok)throw new Error('Manifest is unavailable');
  const assets=await response.json();
  status.textContent='Caching '+assets.length+' public pages and assets…';
  const channel=new MessageChannel();
  channel.port1.onmessage=e=>{if(e.data?.type==='progress')status.textContent='Cached '+e.data.done+' of '+e.data.total+' files; '+e.data.failed+' failures.';
    if(e.data?.type==='complete')status.textContent='Offline cache finished: '+e.data.done+' of '+e.data.total+' files; '+e.data.failed+' failures. Check the browser storage quota if incomplete.';};
  worker.postMessage({action:'PREFETCH',assets},[channel.port2]);
 }
 install.addEventListener('click',()=>populate().catch(err=>{status.textContent='Offline setup failed: '+err.message;}));
 refresh.addEventListener('click',()=>populate().catch(err=>{status.textContent='Refresh failed: '+err.message;}));
 clear.addEventListener('click',async()=>{
  if(!ready()){status.textContent='Offline browser cache is unavailable here.';return;}
  for(const key of await caches.keys())if(key.startsWith('oscp-public-offline-'))await caches.delete(key);
  const reg=await navigator.serviceWorker.getRegistration('./');if(reg)await reg.unregister();
  status.textContent='Reference cache cleared. The current tab and any personal browser storage are unchanged.';
 });
})();
