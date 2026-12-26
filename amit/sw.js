// Network first, so updates show at once; the cached copy opens the app offline.
const C='amit-v1';
self.addEventListener('install',e=>self.skipWaiting());
self.addEventListener('activate',e=>e.waitUntil(self.clients.claim()));
self.addEventListener('fetch',e=>{
  const u=new URL(e.request.url);
  if(e.request.method!=='GET'||u.origin!==location.origin)return;
  e.respondWith(fetch(e.request,{cache:'no-cache'}).then(r=>{const c=r.clone();caches.open(C).then(x=>x.put(e.request,c));return r})
    .catch(()=>caches.match(e.request)));
});
/* notifications (22.12.2026): a weekly job sends one when a weekly task has no day this week */
self.addEventListener('push',e=>{let d={};try{d=e.data.json()}catch(_){d={body:e.data?e.data.text():''}}
  e.waitUntil(self.registration.showNotification(d.title||'Tasks',{body:d.body||'',icon:'icon-192.png',badge:'icon-192.png',tag:d.tag||'rn',lang:'he',dir:'rtl',data:{url:d.url||'./?rn=1'}}))});
self.addEventListener('notificationclick',e=>{e.notification.close();const u=new URL(e.notification.data.url,self.registration.scope).href;
  e.waitUntil(clients.matchAll({type:'window',includeUncontrolled:true}).then(cs=>{for(const c of cs)if(c.url.startsWith(self.registration.scope)&&'focus' in c){c.navigate(u);return c.focus()}return clients.openWindow(u)}))});
