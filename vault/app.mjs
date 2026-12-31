import {MAX_FILE,parseEnvelope,newSalt,derive,seal,openVault,generate} from './crypto.mjs';
const $=id=>document.getElementById(id);
const keyName='passsphere.v1.encrypted';
const fields=['title','username','category','password','url','notes'];
let session=null, stored=null, pending=null, epoch=0, busy=false, editing=null, last=0, failures=0, retryAfter=0, storageOk=true;
const notify=message=>{$('notice').textContent=message;};
function read(){try{return localStorage.getItem(keyName);}catch{storageOk=false;return null;}}
stored=read();
function gate(){
  $('workspace').hidden=true;$('gate').hidden=false;$('status').textContent='Locked';
  $('gateTitle').textContent=pending?'Restore backup':stored?'Unlock your vault':'Create your vault';
  $('gateText').textContent=pending?'Enter the backup’s master passphrase.':stored?'Your secrets stay encrypted on this device.':'Choose a unique master passphrase of at least 16 characters.';
  $('confirmWrap').hidden=!!(stored||pending);$('confirm').required=!(stored||pending);
  $('unlockBtn').textContent=pending?'Verify & restore':stored?'Unlock vault':'Create vault';
  $('unlockBtn').disabled=!storageOk||busy;
}
function clearForm(){
  $('entryForm').reset();$('password').type='password';$('reveal').textContent='Show';$('editor').hidden=true;editing=null;
}
function lock(message='Vault locked.'){
  epoch++;session=null;pending=null;busy=false;
  $('master').value='';$('confirm').value='';$('search').value='';$('importFile').value='';
  clearForm();$('entries').replaceChildren();$('count').textContent='0';gate();notify(message);
}
async function refreshBackup(){
  if(!window.PassSphereDesktop)return;
  $('autoBackupBtn').hidden=false;
  try{$('autoBackupBtn').textContent='Auto backup: '+(await window.PassSphereDesktop.backupStatus()?'on':'off');}catch{$('autoBackupBtn').textContent='Auto backup: unavailable';}
}
async function automaticBackup(raw){
  if(!window.PassSphereDesktop)return;
  try{const result=await window.PassSphereDesktop.writeBackup(raw);if(result==='failed')notify('Vault saved locally; automatic backup failed. Check the Drive folder.');}
  catch{notify('Vault saved locally; automatic backup failed.');}
}
$('autoBackupBtn').onclick=async()=>{
  if(!session||!window.PassSphereDesktop||busy)return;
  try{
    if(await window.PassSphereDesktop.backupStatus()){
      if(confirm('Disable automatic encrypted backups? Existing backup files will stay in the folder.'))await window.PassSphereDesktop.disableBackup();
    }else{
      const raw=stored;
      if(confirm('Save versioned encrypted snapshots to a folder you select after every vault save? Choose your Google Drive synced folder if available.')){
        if(await window.PassSphereDesktop.chooseBackupFolder())await automaticBackup(raw);
      }
    }
    await refreshBackup();
  }catch{notify('Unable to change backup settings.');}
};
function showVault(){
  $('gate').hidden=true;$('workspace').hidden=false;$('status').textContent='Unlocked';last=Date.now();render();refreshBackup();
}
function write(raw,expected){
  if(read()!==expected||!storageOk)throw Error('Vault changed in another window. Lock and reopen.');
  localStorage.setItem(keyName,raw);stored=raw;
}
$('unlockForm').addEventListener('submit',async e=>{
  e.preventDefault();if(busy||!storageOk)return;
  if(Date.now()<retryAfter){notify('Please wait before trying again.');return;}
  const password=$('master').value, confirmation=$('confirm').value;
  $('master').value='';$('confirm').value='';
  const original=stored, candidate=pending, ticket=++epoch;
  busy=true;gate();notify('Checking vault…');
  try{
    let result;
    if(candidate||original){
      result=await openVault(candidate||original,password);
      if(ticket!==epoch||document.hidden)return;
      if(candidate){
        if(original&&!window.confirm('Replace the local vault with this verified backup? Export the current vault first if needed.')){pending=null;notify('Restore cancelled.');return;}
        if(ticket!==epoch)return;
        write(candidate,original);
      }
    }else{
      if(password.length<16||password!==confirmation)throw Error('Choose a matching passphrase of 16 or more characters.');
      const salt=newSalt(), k=await derive(password,salt);
      const raw=await seal([],k,salt);
      if(ticket!==epoch||document.hidden)return;
      write(raw,null);result={key:k,salt,items:[]};
    }
    session=result;pending=null;failures=0;retryAfter=0;showVault();notify('');if(candidate||!original)void automaticBackup(stored);
  }catch(err){
    if(ticket!==epoch)return;
    if(candidate||original){failures++;retryAfter=Date.now()+Math.min(30000,1000*2**Math.min(failures,5));notify('Unable to unlock or restore. Check the passphrase and vault file.');}
    else notify(err.message);
  }finally{if(ticket===epoch){busy=false;if(!session)gate();}}
});
$('restoreBtn').onclick=()=>{if(!busy)$('importFile').click();};
$('importFile').onchange=async()=>{
  const file=$('importFile').files[0];$('importFile').value='';
  if(!file||busy||session)return;
  try{if(file.size>MAX_FILE)throw Error('Too large');const raw=await file.text();pending=JSON.stringify(parseEnvelope(raw));gate();notify('Backup selected. Enter its master passphrase.');}
  catch{pending=null;gate();notify('Invalid or unsupported backup file.');}
};
function node(tag,text,cls){const n=document.createElement(tag);if(text!==undefined)n.textContent=text;if(cls)n.className=cls;return n;}
function button(label,fn){const b=node('button',label);b.type='button';b.onclick=fn;return b;}
function render(){
  if(!session)return;
  const query=$('search').value.toLowerCase();const list=$('entries');list.replaceChildren();
  $('count').textContent=String(session.items.length);
  for(const item of session.items.filter(i=>[i.title,i.username,i.category,i.url].some(v=>v.toLowerCase().includes(query)))){
    const row=node('article',undefined,'entry'), info=node('div'), actions=node('div',undefined,'entry-actions');
    info.append(node('strong',item.title),node('small',[item.username,item.category].filter(Boolean).join(' · ')||'Private entry'));
    actions.append(button('Copy login',()=>copy(item.id,'username')),button('Copy password',()=>copy(item.id,'password')),button('Edit',()=>edit(item.id)),button('Delete',()=>remove(item.id)));
    row.append(info,actions);list.append(row);
  }
  if(!list.childElementCount)list.append(node('div',query?'No matching entries.':'No entries yet. Create your first login.','empty'));
}
async function copy(id,field){
  const value=session?.items.find(i=>i.id===id)?.[field];
  if(value===undefined)return;
  try{await navigator.clipboard.writeText(value);notify('Copied. Your system clipboard may retain this value.');}
  catch{notify('Clipboard unavailable. Open the entry to copy manually.');}
}
function edit(id=null){
  if(!session||busy)return;clearForm();editing=id;
  const item=session.items.find(i=>i.id===id);
  for(const f of fields)$(f).value=item?.[f]||'';
  $('editorTitle').textContent=id?'Edit entry':'New entry';$('editor').hidden=false;$('title').focus();
}
async function save(items){
  if(!session||busy)return false;
  const ticket=epoch, {key,salt}=session, original=stored;
  busy=true;
  try{
    const raw=await seal(items,key,salt);
    if(ticket!==epoch||!session||Date.now()-last>=120000)return false;
    write(raw,original);session.items=items;render();notify('Vault saved.');void automaticBackup(raw);return true;
  }catch{if(ticket===epoch)notify('Unable to save. No changes written.');return false;}
  finally{if(ticket===epoch)busy=false;}
}
$('entryForm').onsubmit=async e=>{
  e.preventDefault();if(!session||busy)return;
  const item={id:editing||crypto.randomUUID()};
  for(const f of fields)item[f]=$(f).value;
  if(!item.title.trim()){notify('Enter a title.');return;}
  const next=editing?session.items.map(i=>i.id===editing?item:i):[...session.items,item];
  if(await save(next))clearForm();
};
async function remove(id){
  if(!session||busy||!window.confirm('Delete this entry?'))return;
  if(await save(session.items.filter(i=>i.id!==id)))clearForm();
}
$('addBtn').onclick=()=>edit();$('closeEditor').onclick=clearForm;
$('allBtn').onclick=()=>{clearForm();$('search').value='';render();};
$('search').oninput=render;$('lockBtn').onclick=()=>lock();
$('generate').onclick=()=>{if(session)$('password').value=generate();};
$('reveal').onclick=()=>{if(session){const p=$('password');p.type=p.type==='password'?'text':'password';$('reveal').textContent=p.type==='password'?'Show':'Hide';}};
$('backupBtn').onclick=()=>{
  if(!session||busy||!stored)return;
  const raw=stored;
  if(window.PassSphereAndroid?.exportEncrypted){window.PassSphereAndroid.exportEncrypted(raw);}
  else{
    const url=URL.createObjectURL(new Blob([raw],{type:'application/json'})), a=document.createElement('a');
    a.href=url;a.download='PassSphere-'+new Date().toISOString().slice(0,10)+'.passsphere';a.click();setTimeout(()=>URL.revokeObjectURL(url),30000);
  }
  notify('Encrypted backup prepared. Choose your Drive folder or upload the file to Google Drive.');
};
for(const type of ['pointerdown','keydown','touchstart'])document.addEventListener(type,e=>{if(e.isTrusted&&session){if(Date.now()-last>=120000)lock();else last=Date.now();}},{capture:true,passive:true});
setInterval(()=>{if(session&&Date.now()-last>=120000)lock('Vault locked after inactivity.');},1000);
document.addEventListener('visibilitychange',()=>{if(document.hidden&&(session||busy))lock();});
window.addEventListener('pagehide',()=>lock());
window.addEventListener('storage',e=>{if(e.key===keyName||e.key===null){stored=read();lock('Vault changed in another window.');}});
window.addEventListener('passsphere-lock',()=>{if(session||busy)lock();});
gate();if(!storageOk)notify('Local secure storage is unavailable. Vault disabled.');
