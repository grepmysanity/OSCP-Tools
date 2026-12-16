/* Optional, user-installed offline reference; no analytics or background requests. */
importScripts('offline-allowlist.js');
const CACHE='oscp-public-offline-2026-11-23-v3';
const CORE=['./','index.html','offline-use.html','style.css','layout.css','navigation.js','sitemap.js'];
const okPath=path=>/^[a-zA-Z0-9_.-]+\.(?:html|js|css|json)$/.test(path)&&OFFLINE_ALLOWED.has(path);
self.addEventListener('install',event=>{self.skipWaiting();});
self.addEventListener('activate',event=>event.waitUntil((async()=>{
 for(const key of await caches.keys())if(key.startsWith('oscp-public-offline-')&&key!==CACHE)await caches.delete(key);
 await self.clients.claim();
})()));
self.addEventListener('message',event=>{
 if(event.data?.action!=='PREFETCH'||!Array.isArray(event.data.assets))return;
 const source=event.ports?.[0];
 event.waitUntil((async()=>{
  const cache=await caches.open(CACHE);let done=0,failed=0;
  const assets=[...new Set(event.data.assets)].filter(x=>typeof x==='string'&&okPath(x)).slice(0,500);
  for(const asset of assets){
   try{const res=await fetch(new URL(asset,self.registration.scope),{cache:'reload'});
    if(!res.ok||res.type==='opaque')throw Error('missing');await cache.put(asset,res.clone());done++;
   }catch{failed++;}if((done+failed)%8===0)source?.postMessage({type:'progress',done,total:assets.length,failed});
  }
  source?.postMessage({type:'complete',done,total:assets.length,failed});
 })());
});
self.addEventListener('fetch',event=>{
 const req=event.request;if(req.method!=='GET')return;
 const uri=new URL(req.url);if(uri.origin!==self.location.origin)return;
 const prefix=new URL(self.registration.scope).pathname;
 if(!uri.pathname.startsWith(prefix))return;
 const name=uri.pathname.slice(prefix.length);
 if(!okPath(name)&&name!=='')return;
 event.respondWith((async()=>{
  const cache=await caches.open(CACHE);
  try {const res=await fetch(req);if(res.ok&&name)await cache.put(req,res.clone());return res;}
  catch {return await cache.match(req)||new Response('Offline page not cached. Open offline-use.html while online to cache the reference.',{status:503,headers:{'Content-Type':'text/plain;charset=utf-8'}});}
 })());
});
