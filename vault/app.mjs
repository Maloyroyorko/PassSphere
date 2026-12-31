import {MAX_FILE,parseEnvelope,newSalt,derive,seal,openVault,generate,deriveRawForDevice,encodeDeviceKey,importDeviceKey,openWithKey} from './crypto.mjs';
import {fillActive,safeOrigin} from './fill.mjs';
const $=id=>document.getElementById(id);
const keyName='passsphere.v1.encrypted';
const fields=['title','username','category','password','url','notes'];
let session=null, stored=null, pending=null, epoch=0, busy=false, editing=null, last=0, failures=0, retryAfter=0, storageOk=true,bioRequest=null;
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
  refreshBio();
}
function clearForm(){
  $('entryForm').reset();$('password').type='password';$('reveal').textContent='Show';$('editor').hidden=true;editing=null;
}
function lock(message='Vault locked.'){
  epoch++;session=null;pending=null;busy=false;bioRequest=null;
  $('master').value='';$('confirm').value='';$('search').value='';$('importFile').value='';
  clearForm();clearRotate();clearBio();$('entries').replaceChildren();$('count').textContent='0';gate();notify(message);
}
async function refreshBackup(){
  if(!window.PassSphereDesktop)return;
  $('autoBackupBtn').hidden=false;$('driveBtn').hidden=false;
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
$('driveBtn').onclick=async()=>{
  if(!session||busy||!stored||!window.PassSphereDesktop)return;
  const raw=stored;
  try{const result=await window.PassSphereDesktop.uploadDrive(raw);
    notify(result==='saved'?'Encrypted snapshot uploaded to Google Drive.':result==='cancelled'?'Drive upload cancelled.':'Drive upload failed. Check the OAuth setup or use an encrypted file backup.');
  }catch{notify('Drive upload failed.');}
};
function expireBio(id,ticket){setTimeout(()=>{if(bioRequest?.id===id&&epoch===ticket){bioRequest=null;busy=false;if(!session)gate();notify('Biometric operation timed out. Use your passphrase.');}},120000);}
function clearBio(){$('bioForm').reset();$('bioPanel').hidden=true;}
function refreshBio(){
  const bridge=window.PassSphereAndroid;
  let available=false, enrolled=false;
  try{available=!!bridge?.biometricAvailable();enrolled=available&&!!stored&&bridge.biometricEnabled(parseEnvelope(stored).salt);}catch{}
  $('bioUnlock').hidden=!(enrolled&&!session&&!pending&&!busy);
  $('bioEnable').hidden=!available;
  $('bioEnable').textContent=enrolled?'Disable biometric unlock':'Enable biometric unlock';
}
$('bioEnable').onclick=()=>{
  if(!session||busy)return;
  const bridge=window.PassSphereAndroid;
  if(bridge.biometricEnabled(session.salt)){
    if(confirm('Disable device biometric unlock?')){bridge.disableBiometric();refreshBio();notify('Biometric unlock disabled.');}
  }else{clearForm();clearRotate();clearBio();$('bioPanel').hidden=false;$('bioMaster').focus();}
};
$('closeBio').onclick=clearBio;
$('bioForm').onsubmit=async e=>{
  e.preventDefault();if(!session||busy||!window.PassSphereAndroid)return;
  const password=$('bioMaster').value;$('bioForm').reset();
  if(Date.now()<retryAfter){notify('Wait before retrying.');return;}
  const ticket=epoch,salt=session.salt,original=stored;busy=true;
  let bytes;
  try{
    await openVault(original,password);
    bytes=await deriveRawForDevice(password,salt);
    if(ticket!==epoch||!session)return;
    const id=crypto.randomUUID();bioRequest={id,ticket,kind:'enable'};expireBio(id,ticket);
    window.PassSphereAndroid.enrollBiometric(id,salt,encodeDeviceKey(bytes));
  }catch{if(ticket===epoch){busy=false;failures++;retryAfter=Date.now()+Math.min(30000,1000*2**Math.min(failures,5));notify('Biometric setup failed. Verify your passphrase.');}}
  finally{bytes?.fill(0);}
};
$('bioUnlock').onclick=()=>{
  if(busy||session||pending||!stored||!window.PassSphereAndroid)return;
  if(Date.now()<retryAfter){notify('Wait before retrying.');return;}
  const id=crypto.randomUUID(),ticket=++epoch;
  bioRequest={id,ticket,kind:'unlock',original:stored};expireBio(id,ticket);busy=true;gate();
  try{window.PassSphereAndroid.unlockBiometric(id,parseEnvelope(stored).salt);}
  catch{bioRequest=null;busy=false;gate();notify('Biometric unlock unavailable.');}
};
window.addEventListener('passsphere-biometric',async e=>{
  const r=bioRequest,d=e.detail;if(!r||d?.id!==r.id||r.ticket!==epoch)return;
  bioRequest=null;
  try{
    if(!d.ok)throw Error('Authentication failed');
    if(r.kind==='enable'){clearBio();refreshBio();notify('Device biometric unlock enabled.');return;}
    const key=await importDeviceKey(d.key);
    const result=await openWithKey(r.original,key);
    if(r.ticket!==epoch||document.hidden||read()!==r.original)return;
    session=result;failures=0;retryAfter=0;showVault();notify('');
  }catch{if(r.ticket===epoch)notify('Biometric operation failed. Use your master passphrase.');}
  finally{if(r.ticket===epoch){busy=false;if(!session)gate();else refreshBio();}}
});
function clearRotate(){$('rotateForm').reset();$('rotatePanel').hidden=true;}
$('rotateBtn').onclick=()=>{if(session&&!busy){clearForm();clearRotate();$('rotatePanel').hidden=false;$('oldMaster').focus();}};
$('closeRotate').onclick=clearRotate;
$('rotateForm').onsubmit=async e=>{
  e.preventDefault();if(!session||busy)return;
  const old=$('oldMaster').value,next=$('newMaster').value,confirm=$('newConfirm').value;
  $('rotateForm').reset();
  if(next.length<16||next!==confirm||next===old){notify('Choose a different matching passphrase of 16 or more characters.');return;}
  if(Date.now()<retryAfter){notify('Wait before retrying.');return;}
  const ticket=epoch,original=stored;busy=true;
  try{
    const verified=await openVault(original,old);
    const salt=newSalt(),key=await derive(next,salt);
    const raw=await seal(verified.items,key,salt);
    if(ticket!==epoch||!session||Date.now()-last>=120000)return;
    write(raw,original);window.PassSphereAndroid?.disableBiometric?.();lock('Passphrase changed. Unlock with the new passphrase.');void automaticBackup(raw);
  }catch{if(ticket===epoch){failures++;retryAfter=Date.now()+Math.min(30000,1000*2**Math.min(failures,5));notify('Could not change the passphrase. No changes made.');}}
  finally{if(ticket===epoch)busy=false;}
};
function showVault(){
  $('gate').hidden=true;$('workspace').hidden=false;$('status').textContent='Unlocked';last=Date.now();render();refreshBackup();refreshBio();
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
        write(candidate,original);window.PassSphereAndroid?.disableBiometric?.();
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
  const ticket=++epoch;busy=true;gate();
  try{
    if(file.size>MAX_FILE)throw Error('Too large');
    const raw=await file.text();
    const parsed=JSON.stringify(parseEnvelope(raw));
    if(ticket!==epoch||session)return;
    pending=parsed;notify('Backup selected. Enter its master passphrase.');
  }catch{if(ticket===epoch){pending=null;notify('Invalid or unsupported backup file.');}}
  finally{if(ticket===epoch){busy=false;gate();}}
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
    if((globalThis.browser||globalThis.chrome)?.scripting?.executeScript&&safeOrigin(item.url))actions.prepend(button('Fill current tab',()=>fill(id)));
    row.append(info,actions);list.append(row);
  }
  if(!list.childElementCount)list.append(node('div',query?'No matching entries.':'No entries yet. Create your first login.','empty'));
}
async function fill(id){
  if(!session||busy)return;
  const item=session.items.find(i=>i.id===id);
  if(!item||!safeOrigin(item.url)||!item.password)return;
  if(!confirm('Fill this entry only on the exact HTTPS origin '+safeOrigin(item.url)+'? The site can access values you fill.'))return;
  if(!session)return;
  try{
    const ticket=epoch;const result=await fillActive(item,()=>!!session&&epoch===ticket);
    notify(result==='filled'?'Filled selected fields. Review the form before submitting.':result==='origin'?'Active tab does not match this entry’s HTTPS origin.':'A supported same-origin login form was not found; use manual copy.');
  }catch{notify('Autofill unavailable on this page. Use manual copy.');}
}
async function copy(id,field){
  const value=session?.items.find(i=>i.id===id)?.[field];
  if(value===undefined)return;
  try{await navigator.clipboard.writeText(value);notify('Copied. Your system clipboard may retain this value.');}
  catch{notify('Clipboard unavailable. Open the entry to copy manually.');}
}
function edit(id=null){
  if(!session||busy)return;clearForm();clearRotate();clearBio();editing=id;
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
$('allBtn').onclick=()=>{clearForm();clearRotate();clearBio();$('search').value='';render();};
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
