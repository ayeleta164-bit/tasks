'use strict';
/* Everything is encrypted on the device (AES-GCM). The key is made from the token (PBKDF2), so there is one thing to enter.
   GitHub holds only the encrypted file. Files with v:1 were made with a family code (until 26.12.2026); a phone that
   can still open one saves it again with the token's key. ls 'kt' = this phone's key is the token's key. */
const DEMO=false;
const LOCK=false, LOCK_AFTER=3*60*1000;   // LOCK: ask for a code on every entry. Off in both apps (1.1.2027)
const REPO='ayeleta164-bit/passwords-ayelet-data';
const API='https://api.github.com/repos/'+REPO, FILE=API+'/contents/data.json';
const ITER=600000;

const $=id=>document.getElementById(id);
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const cl=x=>JSON.parse(JSON.stringify(x));
const uid=()=>Array.from(crypto.getRandomValues(new Uint8Array(12)),b=>b.toString(16).padStart(2,'0')).join('');
const ls={get(k){try{return JSON.parse(localStorage.getItem('pwa.'+k))}catch(e){return null}},
  set(k,v){try{localStorage.setItem('pwa.'+k,JSON.stringify(v))}catch(e){}},
  del(k){try{localStorage.removeItem('pwa.'+k)}catch(e){}}};

/* ---------- crypto ---------- */
const b64=u=>{let s='';for(const b of new Uint8Array(u))s+=String.fromCharCode(b);return btoa(s)};
const unb=s=>Uint8Array.from(atob(s.replace(/\s/g,'')),c=>c.charCodeAt(0));
async function derive(code,salt){
  const k=await crypto.subtle.importKey('raw',new TextEncoder().encode(code.trim().normalize('NFC')),'PBKDF2',false,['deriveKey']);
  return crypto.subtle.deriveKey({name:'PBKDF2',hash:'SHA-256',salt:unb(salt),iterations:ITER},k,{name:'AES-GCM',length:256},false,['encrypt','decrypt']);
}
async function seal(o){const iv=crypto.getRandomValues(new Uint8Array(12));
  return {v:ls.get('kt')?2:1,salt,iv:b64(iv),ct:b64(await crypto.subtle.encrypt({name:'AES-GCM',iv},key,new TextEncoder().encode(JSON.stringify(o))))}}
async function unseal(env,k){try{return JSON.parse(new TextDecoder().decode(await crypto.subtle.decrypt({name:'AES-GCM',iv:unb(env.iv)},k,unb(env.ct))))}
  catch(e){const x=new Error('code');x.code=true;throw x}}

/* the key is kept on the device as a non-extractable CryptoKey */
function idb(mode,fn){return new Promise((res,rej)=>{const o=indexedDB.open('pwa',1);
  o.onupgradeneeded=()=>o.result.createObjectStore('k');o.onerror=()=>rej(o.error);
  o.onsuccess=()=>{const t=o.result.transaction('k',mode),r=fn(t.objectStore('k'));t.oncomplete=()=>{o.result.close();res(r.result)};t.onerror=()=>rej(t.error)}})}
const keyGet=()=>LOCK?Promise.resolve(null):idb('readonly',s=>s.get('key')).catch(()=>null);
const keyPut=v=>LOCK?Promise.resolve():idb('readwrite',s=>s.put(v,'key')).catch(()=>{});

/* with LOCK the token is kept only encrypted with the code, and the key is never kept: without the code nothing opens.
   A forgotten code costs nothing: paste the token again and choose a new one. */
let lockKey=null,lockSalt=null;
async function saveToken(){
  if(!LOCK)return ls.set('token',token);
  if(!lockKey)return;
  const iv=crypto.getRandomValues(new Uint8Array(12));
  ls.set('lock',{salt:lockSalt,iv:b64(iv),ct:b64(await crypto.subtle.encrypt({name:'AES-GCM',iv},lockKey,new TextEncoder().encode(JSON.stringify(token))))});
  ls.del('token');try{indexedDB.deleteDatabase('pwa')}catch(e){}
}

/* ---------- state and sync ---------- */
let token=ls.get('token')||'', key=null, salt=null, sha=null, remote={items:[]}, pending=[], items=[];
let screen='load', q='', flushing=false, flushT=null, saveChain=Promise.resolve();
const open=new Set();
let badAuth=false;   // the token stopped working: a renew button shows under the list

function apply(list,op){
  if(op.k==='set'){const i=list.findIndex(x=>x.id===op.it.id);if(i<0)list.push(cl(op.it));else list[i]=cl(op.it)}
  if(op.k==='del'){const i=list.findIndex(x=>x.id===op.id);if(i>=0)list.splice(i,1)}
  if(op.k==='ren')for(const x of list)if(x.g===op.from)x.g=op.to;
}
function rebuild(){items=cl(remote.items);for(const op of pending)apply(items,op)}
function savePending(){if(DEMO)return;const snap=cl(pending);
  saveChain=saveChain.then(async()=>{if(!key)return;snap.length?ls.set('pending',await seal(snap)):ls.del('pending')}).catch(console.error);return saveChain}
function push(op){pending.push(op);rebuild();if(DEMO){remote={items:cl(items)};pending=[]}
  savePending();render();clearTimeout(flushT);flushT=setTimeout(flush,400)}

async function gh(method,url,body){
  const r=await fetch(url+(method==='GET'?'?t='+Date.now():''),{method,cache:'no-store',body:body&&JSON.stringify(body),
    headers:{Authorization:'Bearer '+token,Accept:'application/vnd.github+json','X-GitHub-Api-Version':'2022-11-28'}});
  if(r.status===401){const e=new Error('auth');e.auth=true;throw e}
  return r;
}
/* the encrypted file, or null when it was not created yet */
async function fetchFile(){
  const r=await gh('GET',FILE);
  if(r.status===404){const p=await gh('GET',API);if(!p.ok){const e=new Error('repo');e.auth=true;throw e}return null}
  if(!r.ok)throw new Error('GET '+r.status);
  const j=await r.json();return {sha:j.sha,env:JSON.parse(new TextDecoder().decode(unb(j.content)))};
}
async function pull(){
  const f=await fetchFile();if(!f){const e=new Error('missing');throw e}
  try{remote=await unseal(f.env,key)}
  catch(e){if(!e.code)throw e;   // the other phone may have saved it with a new key: try the one from our token
    const k=await derive(token,f.env.salt);try{remote=await unseal(f.env,k)}catch(x){x.v=f.env.v;throw x}
    key=k;await keyPut(k);ls.set('kt',true);salt=f.env.salt;await savePending()}
  salt=f.env.salt;sha=f.sha;ls.set('blob',f.env);
}
async function putFile(data){
  const env=await seal(data);
  const r=await gh('PUT',FILE,{message:'update',content:b64(new TextEncoder().encode(JSON.stringify(env))),...(sha?{sha}:{})});
  if(r.ok){sha=(await r.json()).content.sha;ls.set('blob',env)}
  return r;
}
/* save the file again with the key made from the current token */
async function rekey(){
  const k0=key,s0=salt;flushing=true;
  try{const s=b64(crypto.getRandomValues(new Uint8Array(16))),k=await derive(token,s);key=k;salt=s;ls.set('kt',true);
    const r=await putFile(remote);if(!r.ok)throw new Error('PUT '+r.status);
    await keyPut(k);await savePending()}
  catch(e){key=k0;salt=s0;ls.del('kt');sha=null;throw e}
  finally{flushing=false}
}
async function flush(){
  if(DEMO||flushing||!pending.length||!key)return;flushing=true;
  try{
    for(let i=0;i<5&&pending.length;i++){
      if(!sha)await pull();
      const n=pending.length,d=cl(remote);for(const op of pending)apply(d.items,op);
      const r=await putFile(d);
      if(r.ok){remote=d;pending=pending.slice(n);await savePending();continue}
      if(r.status===409||r.status===422){await pull();continue}   // the other phone saved first: take its version, then add ours
      if(r.status===403||r.status===404){const e=new Error('write');e.auth=true;throw e}
      throw new Error('PUT '+r.status);
    }
    rebuild();render();
  }catch(e){console.error(e);if(e.code)return stuck(e.v);
    if(e.auth){badAuth=true;render()}
    toast(e.auth?'השינוי שמור בטלפון, אבל החיבור נותק':'אין חיבור כרגע. זה שמור בטלפון ויעלה לבד')}
  finally{flushing=false;if(pending.length&&key){clearTimeout(flushT);flushT=setTimeout(flush,15000)}}
}
async function refresh(){
  if(DEMO||!key||flushing||document.hidden||screen!=='list')return;
  try{const old=sha;await pull();if(sha!==old||badAuth){badAuth=false;rebuild();render()}if(!ls.get('kt'))await rekey();if(pending.length)flush()}
  catch(e){console.error(e);if(e.code)stuck(e.v);else if(e.auth&&!badAuth){badAuth=true;render()}}
}
/* the file does not open here. The key and unsent changes stay on the phone, in case the right token comes */
let canReset=false;
function stuck(v){closeSheet();screen='token';canReset=true;render(v===1?'קודם פותחים פעם אחת את האפליקציה בטלפון שבו היא כבר עובדת, ואז מנסים כאן שוב':'הטוקן הזה לא פותח את הסיסמאות. צריך את אותו טוקן כמו בטלפון השני')}

/* open with a key: cached copy first, so it works with no internet */
async function enter(){
  if(LOCK&&!lockKey){screen='setcode';render();return}
  const blob=ls.get('blob'),pend=ls.get('pending');
  if(blob){remote=await unseal(blob,key);salt=blob.salt}
  if(pend&&!pending.length)try{pending=await unseal(pend,key)}catch(e){pending=[]}
  rebuild();screen='list';render();refresh();
}
async function boot(){
  if(DEMO){remote={items:DEMO_ITEMS};rebuild();screen='list';render();return}
  if(!token&&ls.get('lock')){   // with LOCK off: once more, to get the token out
    screen='code';render();return}
  if(!token){screen='token';render();return}
  key=await keyGet();const blob=ls.get('blob');
  if(!key&&blob&&blob.v===2){key=await derive(token,blob.salt);await keyPut(key);ls.set('kt',true)}
  if(key&&blob)try{return await enter()}catch(e){console.error(e);key=null}
  await afterToken();
}
async function afterToken(fresh){
  screen='load';render();
  try{const f=await fetchFile();
    if(f&&!fresh){const k=await derive(token,f.env.salt);
      try{await unseal(f.env,k)}catch(e){return stuck(f.env.v)}
      key=k;salt=f.env.salt;ls.set('kt',true);ls.set('blob',f.env)}
    else{salt=b64(crypto.getRandomValues(new Uint8Array(16)));key=await derive(token,salt);ls.set('kt',true);sha=f?f.sha:null;remote={items:[]};
      const r=await putFile(remote);if(!r.ok){key=null;const e=new Error('PUT '+r.status);e.auth=e.write=r.status===403||r.status===404;throw e}}
    await keyPut(key);await saveToken();canReset=false;badAuth=false;sha=null;if(pending.length)await savePending();await enter()}
  catch(e){console.error(e);screen='token';render(e.auth?(e.write?'לטוקן אין הרשאת כתיבה (Contents: Read and write)':'הטוקן לא עובד, או שאין לו גישה למאגר passwords-ayelet-data'):'אין חיבור לאינטרנט, נסי שוב')}
}

/* ---------- screens ---------- */
const S='stroke="#2c2c3a" stroke-width="1.7" fill="none" stroke-linecap="round" stroke-linejoin="round"',F='fill="#e4e2f8"';
const IC=`<svg class="ic" viewBox="0 0 48 48" aria-hidden="true"><path d="M13 21h22a3 3 0 0 1 3 3v14a3 3 0 0 1-3 3H13a3 3 0 0 1-3-3V24a3 3 0 0 1 3-3z" ${F}/><path d="M13 21h22a3 3 0 0 1 3 3v14a3 3 0 0 1-3 3H13a3 3 0 0 1-3-3V24a3 3 0 0 1 3-3zM16 21v-6a8 8 0 0 1 16 0v6M24 29v4" ${S}/></svg>`;   // one symbol for every row
const IC_COPY='<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="8.5" y="8.5" width="12" height="12" rx="2.5"/><path d="M15.500 8.500V6A2.500 2.500 0 0 0 13 3.500H6A2.500 2.500 0 0 0 3.500 6v7A2.500 2.500 0 0 0 6 15.500h2.500"/></svg>';
const IC_OK='<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M5 12.5l4.500 4.500L19 7.500"/></svg>';
const CHEV='<svg class="chev" viewBox="0 0 18 18" aria-hidden="true"><path d="M3 6l6 6 6-6"/></svg>';
const H='<header><h1>My Passwords</h1></header>';
const by=f=>(a,b)=>f(a).localeCompare(f(b),'he',{numeric:true,sensitivity:'base'});
const groups=()=>[...new Set(items.map(x=>x.g).filter(Boolean))].sort(by(x=>x));

function render(err=''){
  const r=$('root');$('fab').hidden=screen!=='list';
  if(screen==='load')r.innerHTML=H+'<div class="msg">רק רגע…</div>';
  if(screen==='token')r.innerHTML=H+`<form class="sec setup" data-form="token"><h2>חיבור ראשוני</h2><p>פעם אחת בכל טלפון. מדביקים כאן את הטוקן מ-GitHub.</p>
    <label>טוקן<input class="in ltr" name="t" type="password" autocomplete="off" placeholder="github_pat_…"></label>
    <div class="err">${esc(err)}</div><button class="btn">המשך</button>${canReset?'<button type="button" class="lnk red" data-act="askreset">להתחיל רשימה חדשה וריקה</button>':''}</form>`;
  if(screen==='setcode')r.innerHTML=H+`<form class="sec setup" data-form="setcode"><h2>בחירת קוד כניסה</h2><p>האפליקציה תבקש אותו בכל כניסה בטלפון הזה. אם תשכחי אותו, אפשר להדביק שוב את הטוקן ולבחור קוד חדש.</p>
    <label>קוד (לפחות 4 תווים)<input class="in ltr" name="c" type="password" autocomplete="new-password"></label>
    <label>שוב אותו קוד<input class="in ltr" name="c2" type="password" autocomplete="new-password"></label>
    <div class="err"></div><button class="btn">שמירה</button></form>`;
  if(screen==='code'){r.innerHTML=H+`<form class="sec setup" data-form="code"><h2>מה הקוד?</h2>${LOCK?'':'<p>בפעם האחרונה. אחרי זה האפליקציה תיפתח בלי קוד.</p>'}
    <input class="in ltr" name="c" type="password" autocomplete="current-password" aria-label="קוד כניסה">
    <div class="err">${esc(err)}</div><button class="btn">כניסה</button><button type="button" class="lnk" data-act="forgot">שכחתי את הקוד</button></form>`;r.querySelector('[name=c]').focus()}
  if(screen==='list'){
    if(!$('list'))r.innerHTML=H+`<div class="sbox"><input class="search" id="q" type="search" placeholder="חיפוש" aria-label="חיפוש" autocomplete="off"><button class="sx" id="qx" data-act="qclear" aria-label="ניקוי החיפוש" hidden><svg viewBox="0 0 24 24" width="22" height="22" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" aria-hidden="true"><path d="M6 6l12 12M18 6L6 18"/></svg></button></div><div class="fold"><button data-act="foldAll" id="fold">סגירת הכל</button></div><div id="list"></div><div class="foot" id="foot"></div>`;
    $('foot').innerHTML=badAuth?'<button class="lnk" data-act="newtok">החיבור נותק. לחידוש עם טוקן חדש</button>':'';
    drawList();
  }
}
const fld=(x,f,label)=>x[f]?`<div class="fld"><div><small>${label}</small><div class="val${f==='p'?' pw':''}">${esc(x[f])}</div></div><button class="copy" data-act="copy" data-id="${esc(x.id)}" data-f="${f}" aria-label="העתקת ${label}">${IC_COPY}</button></div>`:'';
function itemHTML(x,sub){const on=open.has(x.id);
  return `<${sub?'div class="sub"':'section class="sec"'}><button class="head" data-act="tog" data-k="${esc(x.id)}" aria-expanded="${on}">${sub?'':IC}<span class="nm">${esc(x.n)}</span>${CHEV}</button>
  ${on?`<div class="body"><div class="fs">${fld(x,'u','שם משתמש')}${fld(x,'p','סיסמה')}</div>${x.t?`<div class="nt">${esc(x.t)}</div>`:''}</div>`:''}</${sub?'div':'section'}>`}
function drawList(){
  const s=q.trim().toLowerCase(),L=$('list');$('fold').hidden=!open.size;$('qx').hidden=!q;
  if(!items.length){L.innerHTML='<div class="msg">עוד אין כאן סיסמאות.<br>לוחצים על כפתור הפלוס למטה.</div>';return}
  if(s){const m=items.filter(x=>(x.n+' '+(x.g||'')+' '+(x.t||'')).toLowerCase().includes(s)).sort(by(x=>x.n));
    L.innerHTML=m.length?m.map(x=>itemHTML({...x,n:x.g?x.g+' · '+x.n:x.n})).join(''):'<div class="msg">לא נמצא</div>';return}
  const top=[...items.filter(x=>!x.g).map(x=>({n:x.n,x})),...groups().map(g=>({n:g,g}))].sort(by(t=>t.n));
  L.innerHTML=top.map(t=>{if(t.x)return itemHTML(t.x);
    const k='g:'+t.g,on=open.has(k),sub=items.filter(x=>x.g===t.g).sort(by(x=>x.n));
    return `<section class="sec"><button class="head" data-act="tog" data-k="${esc(k)}" aria-expanded="${on}">${IC}<span class="nm">${esc(t.g)}</span><span class="ct">${sub.length}</span>${CHEV}</button>
    ${on?`<div class="subs">${sub.map(x=>itemHTML(x,true)).join('')}<div class="row"><button class="lnk" data-act="add" data-g="${esc(t.g)}">+ הוספה כאן</button></div></div>`:''}</section>`}).join('');
}

/* ---------- sheets ---------- */
let form=null;
function sheet(html){$('layer').innerHTML=`<div class="sheet"><div class="panel" role="dialog" aria-modal="true">${html}</div></div>`}
function closeSheet(){$('layer').innerHTML='';form=null}
function chips(){return [['','בלי תחום'],...groups().map(g=>[g,g])].map(([v,l])=>`<button type="button" class="opt${!form.fresh&&form.g===v?' on':''}" aria-pressed="${!form.fresh&&form.g===v}" data-act="pick" data-g="${esc(v)}">${esc(l)}</button>`).join('')+
  `<button type="button" class="opt${form.fresh?' on':''}" aria-pressed="${!!form.fresh}" data-act="fresh">+ תחום חדש</button>`}
function openForm(x,g){
  form={id:x?x.id:null,g:x?x.g||'':g||'',fresh:false};
  const i=(n,l,v,c='',ph='')=>`<label>${l}<input class="in ${c}" name="${n}" type="text" value="${esc(v)}" placeholder="${ph}" autocomplete="off" autocapitalize="off" autocorrect="off" spellcheck="false"></label>`;
  sheet(`<form data-form="item"><h2>${x?'עריכה':'סיסמה חדשה'}</h2>
    ${x?'':`<button type="button" class="lnk" data-act="paste">הדבקה מהודעה</button><textarea class="in" id="paste" rows="4" hidden aria-label="הודעה להדבקה" placeholder="בר אילן&#10;365&#10;שם משתמש: ...&#10;סיסמה: ..."></textarea>`}
    ${i('n','למה הסיסמה?',x?x.n:'','','למשל: בנק, מייל, 365')}
    ${i('u','שם משתמש',x?x.u:'','ltr')}${i('p','סיסמה',x?x.p:'','ltr')}
    <label>שייך לתחום?</label><div class="opts" id="chips">${chips()}</div>
    <input class="in" name="g" id="fresh" type="text" placeholder="שם התחום, למשל: בר אילן" aria-label="שם התחום החדש" autocomplete="off" hidden>
    ${i('t','הערה (לא חובה)',x?x.t:'')}
    <div class="err" id="ferr"></div>
    <button class="btn">שמירה</button><button type="button" class="btn sec2" data-act="close">ביטול</button>
    ${x?`<button type="button" class="lnk red" data-act="askdel">מחיקה</button>`:''}</form>`);
}
function setGroup(g){const has=groups().includes(g)||!g;form.g=has?g:'';form.fresh=!has;$('fresh').hidden=has;$('fresh').value=has?'':g;$('chips').innerHTML=chips()}

/* long press on a name (or right click on a computer) opens its menu */
function openMenu(k){
  const g=k.startsWith('g:')?k.slice(2):null,x=g===null&&items.find(i=>i.id===k);if(g===null&&!x)return;
  const b=(l,a,c='')=>`<button class="mi ${c}" data-act="${a}" data-id="${esc(x?x.id:'')}" data-g="${esc(g||'')}">${l}</button>`;
  form=null;sheet(`<h2>${esc(x?x.n:g)}</h2>`+(x?b('עריכה','edit')+b('מחיקה','askdel','red'):b('שינוי שם','ren')+b('הוספת סיסמה כאן','add'))+b('ביטול','close','dim'));
}
let lpT=null,lpDone=false,lpX=0,lpY=0;
const lpStop=()=>{clearTimeout(lpT);lpT=null};
document.addEventListener('pointerdown',e=>{lpStop();lpDone=false;const b=e.target.closest('.head');if(!b||e.button)return;
  lpX=e.clientX;lpY=e.clientY;lpT=setTimeout(()=>{lpT=null;lpDone=true;openMenu(b.dataset.k)},480)});
document.addEventListener('pointermove',e=>{if(lpT&&Math.hypot(e.clientX-lpX,e.clientY-lpY)>10)lpStop()});
for(const n of ['pointerup','pointercancel'])document.addEventListener(n,lpStop);
addEventListener('scroll',lpStop,{passive:true});
document.addEventListener('click',e=>{if(lpDone){lpDone=false;e.preventDefault();e.stopImmediatePropagation()}},true);   // letting go after a long press is not a tap
document.addEventListener('contextmenu',e=>{const b=e.target.closest('.head');if(!b)return;e.preventDefault();lpStop();if(!lpDone)openMenu(b.dataset.k)});

/* a message pasted from WhatsApp -> {g,n,u,p}; labelled lines first, the rest by order: area, name, user, password */
function parseMsg(txt){
  const out={},rest=[];let wait=null;
  const LB=[['g',/^(?:תחום|קטגוריה)/],['n',/^(?:שם האתר|שם האפליקציה|אתר|אפליקציה)/],['u',/^(?:שם[ _]?(?:ה)?משתמש|משתמש|יוזר|user ?name|user|אימייל|מייל|e-?mail)/i],['p',/^(?:ה?סיסמה|ה?סיסמא|password|pass)/i]];
  for(let l of txt.split(/\r?\n/)){
    l=l.replace(/[\u200e\u200f\u202a-\u202e\u2066-\u2069]/g,'').replace(/^\[[^\]]*\d:\d\d[^\]]*\]\s*[^:]+:\s*/,'').trim();if(!l)continue;
    if(wait){out[wait]=l;wait=null;continue}
    let hit=false;
    for(const [k,re] of LB){const m=l.match(re);if(!m||out[k])continue;const tail=l.slice(m[0].length);
      if(/^\s*[:=]?\s*$/.test(tail)&&(k==='u'||k==='p'||/[:=]/.test(tail))){wait=k;hit=true;break}
      const v=tail.match(k==='u'||k==='p'?/^(?:\s*[:=]\s*|\s+[-–]\s+|\s+)(.+)$/:/^\s*[:=]\s*(.+)$/);
      if(v){out[k]=v[1];hit=true;break}}
    if(!hit)rest.push(l);
  }
  for(const k of ['p','u','n','g'])if(!out[k]&&rest.length)out[k]=rest.pop();
  return out;
}
function toast(m){const t=$('toast');t.textContent=m;t.hidden=false;clearTimeout(toast.t);toast.t=setTimeout(()=>t.hidden=true,3500)}
async function copyText(s){
  try{await navigator.clipboard.writeText(s);return true}catch(e){}
  const a=document.createElement('textarea');a.value=s;a.style.position='fixed';a.style.opacity='0';document.body.append(a);a.select();
  let ok=false;try{ok=document.execCommand('copy')}catch(e){}a.remove();return ok;
}

/* ---------- actions ---------- */
document.addEventListener('click',async e=>{
  if(e.target.classList.contains('sheet')&&!form)return closeSheet();   // a half-filled form is not lost by a stray tap
  const b=e.target.closest('[data-act]');if(!b)return;const d=b.dataset;
  switch(d.act){
    case 'tog':open.has(d.k)?open.delete(d.k):open.add(d.k);drawList();[...document.querySelectorAll('[data-act=tog]')].find(x=>x.dataset.k===d.k)?.focus({preventScroll:true});break;
    case 'qclear':q='';$('q').value='';drawList();$('q').focus();break;
    case 'foldAll':open.clear();drawList();scrollTo({top:0,behavior:'smooth'});break;
    case 'copy':{const x=items.find(i=>i.id===d.id);if(!x)return;const ok=await copyText(x[d.f]);
      if(!ok)return toast('ההעתקה לא הצליחה. אפשר ללחוץ לחיצה ארוכה על הטקסט');
      toast(d.f==='p'?'הסיסמה הועתקה':'שם המשתמש הועתק');b.innerHTML=IC_OK;b.classList.add('ok');setTimeout(()=>{b.innerHTML=IC_COPY;b.classList.remove('ok')},2500);break}
    case 'add':openForm(null,d.g);break;
    case 'edit':openForm(items.find(x=>x.id===d.id));break;
    case 'close':closeSheet();break;
    case 'pick':form.g=d.g;form.fresh=false;$('fresh').hidden=true;$('fresh').value='';$('chips').innerHTML=chips();break;
    case 'fresh':form.fresh=true;$('fresh').hidden=false;$('chips').innerHTML=chips();$('fresh').focus();break;
    case 'paste':$('paste').hidden=false;$('paste').focus();break;
    case 'askdel':{const x=items.find(i=>i.id===(d.id||form.id));if(!x)return closeSheet();const id=x.id;form=null;
      sheet(`<h2>למחוק את "${esc(x.n)}"?</h2><button class="btn red" data-act="del" data-id="${esc(id)}">כן, למחוק</button><button class="btn sec2" data-act="close">לא, להשאיר</button>`);break}
    case 'del':closeSheet();open.delete(d.id);push({k:'del',id:d.id});toast('נמחק');break;
    case 'ren':sheet(`<form data-form="ren" data-g="${esc(d.g)}"><h2>שינוי שם התחום</h2><input class="in" name="g" value="${esc(d.g)}" aria-label="שם התחום" autocomplete="off"><button class="btn">שמירה</button><button type="button" class="btn sec2" data-act="close">ביטול</button></form>`);break;
    case 'forgot':sheet('<h2>שכחת את הקוד?</h2><p>הסיסמאות נשארות שמורות. מדביקים שוב את הטוקן ובוחרים קוד חדש.</p><button class="btn" data-act="forgotok">להדביק טוקן</button><button class="btn sec2" data-act="close">ביטול</button>');break;
    case 'forgotok':closeSheet();ls.del('lock');token='';screen='token';render();break;
    case 'askreset':sheet('<h2>להתחיל מרשימה ריקה?</h2><p>כל הסיסמאות ששמורות עכשיו יימחקו, בשני הטלפונים.</p><button class="btn red" data-act="reset">כן, למחוק ולהתחיל מחדש</button><button class="btn sec2" data-act="close">ביטול</button>');break;
    case 'reset':closeSheet();pending=[];ls.del('pending');await afterToken(true);break;
    case 'newtok':if(DEMO)return toast('זו תצוגה לדוגמה');sheet(`<form data-form="newtok"><h2>טוקן חדש</h2><input class="in ltr" name="t" type="password" autocomplete="off" aria-label="טוקן" placeholder="github_pat_…"><button class="btn">שמירה</button><button type="button" class="btn sec2" data-act="close">ביטול</button></form>`);break;
  }
});
document.addEventListener('input',e=>{
  if(e.target.id==='q'){q=e.target.value;drawList()}
  if(e.target.id==='paste'){const m=parseMsg(e.target.value),f=e.target.form;for(const k of ['n','u','p'])f.elements[k].value=m[k]||'';if(m.g)setGroup(m.g)}
});
document.addEventListener('submit',async e=>{
  e.preventDefault();const f=e.target,v=n=>f.elements[n].value.trim(),btn=f.querySelector('.btn');
  switch(f.dataset.form){
    case 'token':if(!v('t'))return;token=v('t');btn.disabled=true;await afterToken();break;
    case 'newtok':if(!v('t'))return;token=v('t');await saveToken();ls.del('kt');closeSheet();refresh();break;
    case 'setcode':{const c=v('c'),er=f.querySelector('.err');
      if(c.length<4)return er.textContent='הקוד קצר מדי, צריך לפחות 4 תווים';
      if(c!==v('c2'))return er.textContent='שני הקודים לא זהים';
      btn.disabled=true;lockSalt=b64(crypto.getRandomValues(new Uint8Array(16)));lockKey=await derive(c,lockSalt);await saveToken();await enter();break}
    case 'code':{const c=v('c'),L=ls.get('lock');if(!c||!L)return;btn.disabled=true;const k=await derive(c,L.salt);
      try{token=await unseal(L,k)}catch(x){return render('הקוד לא נכון, נסי שוב')}
      lockKey=k;lockSalt=L.salt;if(!LOCK){await saveToken();ls.del('lock')}await boot();break}
    case 'ren':{const g=v('g'),from=f.dataset.g;if(!g)return;closeSheet();if(g!==from){if(open.delete('g:'+from))open.add('g:'+g);push({k:'ren',from,to:g})}break}
    case 'item':{const er=$('ferr');
      if(!v('n'))return er.textContent='חסר שם: למה הסיסמה?';
      if(!v('u')&&!v('p'))return er.textContent='חסר שם משתמש או סיסמה';
      if(form.fresh&&!v('g'))return er.textContent='חסר שם לתחום החדש';
      const it={id:form.id||uid(),g:form.fresh?v('g'):form.g,n:v('n'),u:v('u'),p:v('p'),t:v('t')};
      open.add(it.id);if(it.g)open.add('g:'+it.g);q='';if($('q'))$('q').value='';closeSheet();push({k:'set',it});toast('נשמר');break}
  }
});
let hidAt=0;
document.addEventListener('visibilitychange',()=>{
  if(document.hidden){hidAt=Date.now();return}
  if(LOCK&&lockKey&&Date.now()-hidAt>LOCK_AFTER){$('root').innerHTML='';closeSheet();location.reload();return}   // long enough to go and paste, then locked
  refresh()});
setInterval(refresh,60000);
addEventListener('online',()=>{refresh();flush()});
const DEMO_ITEMS=DEMO?[
  {id:'1',g:'בר אילן',n:'אפליקציה של האוניברסיטה',u:'ima.demo',p:'Demo-1234',t:''},
  {id:'2',g:'בר אילן',n:'365',u:'ima@example.com',p:'Office!55',t:''},
  {id:'3',g:'',n:'חשמל',u:'ima@example.com',p:'Light0O1l',t:'מספר לקוח בחשבון הנייר'},
  {id:'4',g:'',n:'קופת חולים',u:'000000000',p:'Health77',t:''},
  {id:'5',g:'קניות',n:'סופר',u:'ima@example.com',p:'Milk2026',t:''}]:[];
boot();
if(!DEMO&&'serviceWorker' in navigator)navigator.serviceWorker.register('sw.js').catch(()=>{});
