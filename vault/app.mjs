import {CURRENT_VERSION,MAX_FILE,parseEnvelope,newSalt,derive,seal,openVault,generate,deriveRawForDevice,encodeDeviceKey,importDeviceKey,openWithKey} from './crypto.mjs';
import {fillActive,safeOrigin} from './fill.mjs';
import {filterEntries,categories,health} from './search.mjs';
import {cloudAvailable,cloudRequest} from './cloud.mjs';
import {attemptDelay,validAttemptLimit,DEFAULT_ATTEMPT_LIMIT} from './attempts.mjs';
import {commitCiphertext} from './storage.mjs';
const $=id=>document.getElementById(id);
const keyName='passsphere.v1.encrypted';
const fields=['title','username','category','password','url','notes'];
let session=null, stored=null, pending=null, epoch=0, busy=false, editing=null, last=0, failures=0, retryAfter=0, storageOk=true,bioRequest=null;
let favoritesOnly=false,idleMinutes=2,cloudAuto=false,cloudQueued=null,cloudRunning=false,cloudHistoryOpen=false,cloudConsent=0;
let cloudConnecting=false,cloudRefreshSerial=0,reopenCloudAfterConnect=false,cloudConnectMessage='',lastDriveReceipt=null,cloudManualUploading=false;
try{const n=Number(localStorage.getItem('passsphere.idle'));if([1,2,5,10].includes(n))idleMinutes=n;}catch{}
const idleMs=()=>idleMinutes*60000;
const attemptKey='passsphere.unlock-attempts.v1';
const limitKey='passsphere.unlock-limit.v1';
let attemptLimit=DEFAULT_ATTEMPT_LIMIT;
try{const n=Number(localStorage.getItem(limitKey));if(validAttemptLimit(n))attemptLimit=n;}catch{storageOk=false;}
function loadAttempts(){
  try{
    const state=JSON.parse(localStorage.getItem(attemptKey)||'null');
    if(state&&Number.isSafeInteger(state.failures)&&state.failures>=0&&state.failures<=20&&Number.isSafeInteger(state.retryAfter)&&state.retryAfter>=0){
      failures=state.failures;retryAfter=Math.min(state.retryAfter,Date.now()+900000);
    }else{failures=0;retryAfter=0;}
  }catch{storageOk=false;}
}
function persistAttempts(){
  try{localStorage.setItem(attemptKey,JSON.stringify({failures,retryAfter}));}
  catch{storageOk=false;}
}
function failAttempt(){
  loadAttempts();failures=Math.min(20,failures+1);
  const delay=attemptDelay(failures,attemptLimit);
  retryAfter=Date.now()+delay;persistAttempts();
  if(session&&(!storageOk||failures>=attemptLimit))lock('Vault locked after repeated failed passphrase attempts.');
  updateAttemptStatus();
}
function clearAttempts(){failures=0;retryAfter=0;persistAttempts();if(!storageOk){lock('Local security storage unavailable.');throw Error('Security storage unavailable');}}
function retryBlocked(){loadAttempts();return !storageOk||Date.now()<retryAfter;}
function updateAttemptStatus(){
  if(session)return;
  loadAttempts();
  const seconds=Math.max(0,Math.ceil((retryAfter-Date.now())/1000));
  $('attemptStatus').textContent=!storageOk?'Local security storage unavailable. Unlock disabled.':seconds?'Too many or incorrect passphrase attempts. Retry in '+seconds+'s.':failures?'Failed attempts: '+failures+'.':'';
  $('unlockBtn').disabled=!storageOk||busy||seconds>0;
  $('bioUnlock').disabled=!storageOk||busy||seconds>0;
}
let idleTimer;
function checkIdle(){if(session&&Date.now()-last>=idleMs())lock('Vault locked after inactivity.');}
function armIdle(){clearTimeout(idleTimer);if(session)idleTimer=setTimeout(checkIdle,Math.max(0,last+idleMs()-Date.now()));}
function touchIdle(){if(session){last=Date.now();armIdle();}}
async function confirmAction(message){
  const ticket=epoch;
  const accepted=window.PassSphereDesktop?.confirmAction?await window.PassSphereDesktop.confirmAction(message):window.confirm(message);
  checkIdle();
  return accepted&&ticket===epoch;
}
const notify=message=>{$('notice').textContent=message;};
function read(){try{return localStorage.getItem(keyName);}catch{storageOk=false;return null;}}
stored=read();
function gate(){
  $('workspace').hidden=true;$('gate').hidden=false;$('status').textContent='Locked';
  $('gateTitle').textContent=pending?'Restore backup':stored?'Unlock your vault':'Create your vault';
  $('gateText').textContent=pending?'Enter the backup’s master passphrase. Replacing a local vault also requires its current passphrase.':stored?'Your secrets stay encrypted on this device.':'Choose a unique master passphrase of at least 16 characters.';
  $('currentWrap').hidden=!(stored&&pending);$('currentMaster').required=!!(stored&&pending);
  $('confirmWrap').hidden=!!(stored||pending);$('confirm').required=!(stored||pending);
  $('unlockBtn').textContent=pending?'Verify & restore':stored?'Unlock vault':'Create vault';
  $('unlockBtn').disabled=!storageOk||busy;
  $('cloudRestoreBtn').hidden=!cloudAvailable();$('cloudRestoreBtn').disabled=cloudConnecting;
  showDriveGateStatus();

  $('cancelRestoreBtn').hidden=!pending||busy;
  refreshBio();updateAttemptStatus();
}
function clearForm(){
  $('entryForm').reset();$('entryStrength').textContent='';$('password').type='password';$('reveal').textContent='Show';$('editor').hidden=true;editing=null;
}
function clearDriveReceipt(){lastDriveReceipt=null;$('cloudReceipt').hidden=true;}
function recordDriveReceipt(result){
  const r=result?.receipt;if(result?.ok!==true||typeof r?.id!=='string'||!/^[-_A-Za-z0-9]{1,256}$/.test(r.id)||typeof r.name!=='string'||!/^PassSphere-[A-Za-z0-9_-]{1,160}\.passsphere$/.test(r.name)){clearDriveReceipt();return false;}
  lastDriveReceipt={id:r.id,name:r.name};$('cloudLast').textContent='Last encrypted backup: '+new Date().toLocaleString()+' · '+r.name+' · My Drive / PassSphere Backups';$('cloudReceipt').hidden=false;return true;
}
$('copyDriveLink').onclick=async()=>{
  if(!session||!lastDriveReceipt)return;
  const url='https://drive.google.com/file/d/'+lastDriveReceipt.id+'/view';
  try{if(window.PassSphereDesktop?.copySecret)await window.PassSphereDesktop.copySecret(url);else if(window.PassSphereAndroid?.copySecret)window.PassSphereAndroid.copySecret(url);else await navigator.clipboard.writeText(url);notify('Drive file link copied. Paste it into your browser using the authorized Google account.');}catch{notify('Could not copy Drive link. Search for the exact filename above.');}
};
function pauseCloud(){cloudConsent++;cloudAuto=false;cloudQueued=null;$('cloudAuto').checked=false;$('cloudAuto').disabled=true;}
function lock(message='Vault locked.'){
  clearTimeout(idleTimer);epoch++;session=null;pending=null;busy=false;bioRequest=null;pauseCloud();clearDriveReceipt();$('cloudLast').textContent='';
  $('master').value='';$('confirm').value='';$('currentMaster').value='';$('masterStrength').textContent='';$('search').value='';$('importFile').value='';
  clearForm();clearRotate();clearBio();clearPanels();hideCloudHistory();favoritesOnly=false;$('favoriteBtn').setAttribute('aria-pressed','false');$('favoriteBtn').classList.remove('selected');$('categoryFilter').replaceChildren(new Option('All categories',''));$('sortFilter').value='alpha';$('matches').textContent='0 entries';$('health').textContent='';$('entries').replaceChildren();$('count').textContent='0';gate();notify(message);
}
async function refreshBackup(){
  $('driveBtn').hidden=!cloudAvailable();
  if(!window.PassSphereDesktop)return;
  $('autoBackupBtn').hidden=false;
  try{$('autoBackupBtn').textContent='Auto backup: '+(await window.PassSphereDesktop.backupStatus()?'on':'off');}catch{$('autoBackupBtn').textContent='Auto backup: unavailable';}
}
async function automaticBackup(raw){
  if(!session)return;
  if(cloudAuto&&cloudAvailable())queueCloud(raw);
  if(!window.PassSphereDesktop)return;
  try{const result=await window.PassSphereDesktop.writeBackup(raw);if(result==='failed')notify('Vault saved locally; automatic backup failed. Check the Drive folder.');}
  catch{notify('Vault saved locally; automatic backup failed.');}
}
$('autoBackupBtn').onclick=async()=>{
  if(!session||!window.PassSphereDesktop||busy)return;
  try{
    if(await window.PassSphereDesktop.backupStatus()){
      if(await confirmAction('Disable automatic encrypted backups? Existing backup files will stay in the folder.'))await window.PassSphereDesktop.disableBackup();
    }else{
      const raw=stored;
      if(await confirmAction('Save versioned encrypted snapshots to a folder you select after every vault save? Choose your Google Drive synced folder if available.')){
        const ticket=epoch;if(await window.PassSphereDesktop.chooseBackupFolder()&&session&&ticket===epoch)await automaticBackup(raw);
      }
    }
    await refreshBackup();
  }catch{notify('Unable to change backup settings.');}
};
function clearPanels(){$('settingsPanel').hidden=true;$('cloudPanel').hidden=true;}
function hideCloudHistory(){cloudHistoryOpen=false;$('cloudHistory').hidden=true;$('cloudList').replaceChildren();}
function refreshIdle(){$('idleSelect').value=String(idleMinutes);$('lockLabel').textContent='Auto-lock after '+idleMinutes+' minute'+(idleMinutes===1?'':'s');}
$('settingsBtn').onclick=()=>{if(session&&!busy){clearForm();clearRotate();clearBio();clearPanels();refreshIdle();$('attemptLimit').value=String(attemptLimit);$('settingsPanel').hidden=false;}};
$('closeSettings').onclick=clearPanels;$('idleSelect').onchange=()=>{const n=Number($('idleSelect').value);if(!session||![1,2,5,10].includes(n))return;idleMinutes=n;touchIdle();try{localStorage.setItem('passsphere.idle',String(n));}catch{}refreshIdle();};
$('attemptLimit').onchange=()=>{
  const n=Number($('attemptLimit').value);
  if(!session||busy||retryBlocked()||!validAttemptLimit(n)){$('attemptLimit').value=String(attemptLimit);return;}
  try{localStorage.setItem(limitKey,String(n));attemptLimit=n;touchIdle();notify('Failed-attempt threshold updated.');}
  catch{$('attemptLimit').value=String(attemptLimit);notify('Unable to save security settings.');}
};
function showDriveGateStatus(){
  const status=$('driveGateStatus');
  status.textContent=cloudAvailable()&&!session?cloudConnectMessage:'';
  status.hidden=!status.textContent;
}
function disableCloudActions(){for(const id of ['cloudConnect','cloudNow','cloudDisconnect','cloudAuto'])$(id).disabled=true;}
function renderConnecting(){
  disableCloudActions();
  $('cloudStatus').textContent='Connecting to Google… Finish authorization in Google, then return and unlock if needed.';
  $('cloudConnect').textContent='Waiting for Google…';
}
async function refreshCloud(){
  if(!cloudAvailable())return false;
  const serial=++cloudRefreshSerial,ticket=epoch,consent=cloudConsent;
  if(cloudConnecting){renderConnecting();return false;}
  disableCloudActions();
  $('cloudStatus').textContent='Checking Google Drive connection…';
  try{
    const result=await cloudRequest('status');
    if(serial!==cloudRefreshSerial||ticket!==epoch||consent!==cloudConsent||cloudConnecting)return null;
    if(result?.ok!==true)throw Error('Status not available');
    const connected=result.connected===true&&typeof result.connection==='string'&&!!result.connection;
    if(!connected&&(cloudAuto||cloudQueued))pauseCloud();
    $('cloudStatus').textContent=connected?'Connected for this session':result.oauthMode==='custom'?'Developer setup needed — this build has no registered PassSphere OAuth client.':'Not connected — sign in to Google to authorize encrypted backups';
    $('cloudConnect').textContent=result.oauthMode==='custom'?'Connect with developer OAuth JSON':'Continue with Google';
    $('oauthSetup').hidden=result.oauthMode!=='custom';
    $('cloudConnect').disabled=connected;$('cloudNow').disabled=!connected||cloudManualUploading;$('cloudDisconnect').disabled=!connected;
    $('cloudAuto').checked=cloudAuto;$('cloudAuto').disabled=!connected;
    return connected;
  }catch{
    if(serial===cloudRefreshSerial&&ticket===epoch&&consent===cloudConsent&&!cloudConnecting){
      if(cloudAuto||cloudQueued)pauseCloud();
      $('cloudStatus').textContent='Unable to check Google Drive. Return to the panel or try connecting again.';
      $('cloudConnect').textContent='Continue with Google';$('cloudConnect').disabled=false;
    }
    return false;
  }
}
async function queueCloud(raw){
  cloudQueued={raw,consent:cloudConsent,ticket:epoch};
  if(cloudRunning||cloudManualUploading)return;
  cloudRunning=true;
  const live=s=>!!session&&cloudAuto&&s.consent===cloudConsent&&s.ticket===epoch;
  try{
    while(cloudQueued){
      const snapshot=cloudQueued;cloudQueued=null;
      if(!live(snapshot))continue;
      try{
        const status=await cloudRequest('status');
        if(!live(snapshot))continue;
        if(!status.connected||typeof status.connection!=='string'||!status.connection){pauseCloud();$('cloudLast').textContent='Automatic backup paused — reconnect Google Drive.';continue;}
        clearDriveReceipt();$('cloudLast').textContent='Uploading encrypted backup…';
        const result=await cloudRequest('upload',snapshot.raw,status.connection);
        if(!live(snapshot))continue;
        if(!recordDriveReceipt(result)){$('cloudLast').textContent=(result.error||'Backup upload could not be confirmed.')+' Vault remains saved locally.';pauseCloud();}
      }catch{if(live(snapshot)){pauseCloud();$('cloudLast').textContent='Backup failed; vault remains saved locally.';}}
    }
  }finally{cloudRunning=false;}
}
$('driveBtn').onclick=()=>{if(session&&!busy){clearForm();clearRotate();clearBio();clearPanels();$('cloudPanel').hidden=false;$('cloudAuto').disabled=true;void refreshCloud();}};
$('closeCloud').onclick=()=>{reopenCloudAfterConnect=false;clearPanels();};
$('cloudConnect').onclick=async()=>{
  if(!session||busy||cloudConnecting)return;
  pauseCloud();cloudConnecting=true;++cloudRefreshSerial;reopenCloudAfterConnect=true;
  cloudConnectMessage='Google authorization in progress. Vault stays locked when you leave PassSphere.';
  renderConnecting();showDriveGateStatus();notify('Complete Google authorization in the browser.');
  let result;
  try{result=await cloudRequest('connect');}
  catch{result={ok:false,error:'Google authorization could not be completed.'};}
  finally{cloudConnecting=false;$('cloudRestoreBtn').disabled=false;}
  // The callback alone is not proof of a usable connection. Verify native status before showing success.
  const connected=await refreshCloud();
  cloudConnectMessage=connected===true?'Google Drive connected. Unlock your vault to manage encrypted backups.':result?.ok&&connected===null?'Google authorization returned. Unlock to check the connection.':result?.ok?'Google authorized the request, but the connection could not be confirmed. Check Google Drive backups.':result?.error||'Google authorization failed. Try again.';
  if(session){
    if(reopenCloudAfterConnect&&!$('cloudPanel').hidden)reopenCloudAfterConnect=false;
    notify(connected===true?'Google Drive connected. Encrypted backups are ready.':cloudConnectMessage);
  }else{showDriveGateStatus();notify('');}
};
$('cloudNow').onclick=async()=>{
  if(!session||busy||!stored||cloudConnecting||cloudManualUploading)return;
  if(cloudRunning){notify('Automatic backup is in progress. Wait for its result.');return;}
  cloudManualUploading=true;$('cloudNow').disabled=true;clearDriveReceipt();$('cloudLast').textContent='Checking Google Drive…';
  const ticket=epoch, consent=cloudConsent, snapshot=stored;
  const live=()=>session&&ticket===epoch&&consent===cloudConsent;
  try{
    const status=await cloudRequest('status');
    if(!live())return;
    if(!status.connected||!status.connection){$('cloudLast').textContent='Backup not uploaded — reconnect Google Drive.';notify('Reconnect Google Drive.');return;}
    clearDriveReceipt();$('cloudLast').textContent='Uploading encrypted backup…';
    const result=await cloudRequest('upload',snapshot,status.connection);
    if(!live())return;
    if(recordDriveReceipt(result))notify('Encrypted snapshot uploaded. Copy the Drive file link to verify.');
    else{notify(result.error||'Upload could not be confirmed.');$('cloudLast').textContent=(result.error||'Backup upload could not be confirmed.')+' Vault remains saved locally.';}
  }catch{if(live()){clearDriveReceipt();$('cloudLast').textContent='Backup upload could not be confirmed; vault remains saved locally.';notify('Encrypted backup failed.');}}
  finally{cloudManualUploading=false;if(session){void refreshCloud();if(cloudAuto&&cloudQueued)void queueCloud(cloudQueued.raw);}}
};
$('cloudAuto').onchange=()=>{
  if(!session)return;
  cloudConsent++;cloudAuto=$('cloudAuto').checked;
  
  if(cloudAuto&&stored)void queueCloud(stored);else cloudQueued=null;
};
$('cloudDisconnect').onclick=async()=>{
  if(!session||!await confirmAction('Disconnect Google Drive? Existing encrypted snapshots will remain.'))return;
  pauseCloud();clearDriveReceipt();$('cloudLast').textContent='';cloudConnectMessage='';reopenCloudAfterConnect=false;
  const r=await cloudRequest('disconnect');notify(r.ok?'Google Drive disconnected.':r.error||'Disconnected locally; revoke account access in Google settings if needed.');await refreshCloud();
};
$('cloudRestoreBtn').onclick=async()=>{
  if(session||busy||cloudHistoryOpen||cloudConnecting)return;
  const ticket=++epoch;cloudHistoryOpen=true;notify('Connecting to Google Drive…');
  try{
    const status=await cloudRequest('status');
    if(ticket!==epoch||session||!cloudHistoryOpen)return;
    if(!status.connected){
      const result=await cloudRequest('connect');
      if(!result.ok)throw Error(result.error||'Connection failed');
    }
    if(ticket!==epoch||session||!cloudHistoryOpen)return;
    const result=await cloudRequest('list');
    if(!result.ok)throw Error(result.error||'Unable to list backups');
    if(ticket!==epoch||session||!cloudHistoryOpen)return;
    $('cloudHistory').hidden=false;$('cloudList').replaceChildren();
    for(const file of result.files||[]){
      $('cloudList').append(button(file.name+' · '+(file.modified||''),async()=>{
        if(session||busy||!cloudHistoryOpen)return;
        const selection=++epoch;busy=true;gate();
        try{
          const response=await cloudRequest('download',file.id);
          if(!response.ok)throw Error(response.error||'Download failed');
          const raw=JSON.stringify(parseEnvelope(response.raw));
          if(selection!==epoch||session)return;
          pending=raw;hideCloudHistory();notify('Backup ready. Enter its original master passphrase.');
        }catch{if(selection===epoch)notify('Unable to download a valid encrypted backup.');}
        finally{if(selection===epoch){busy=false;gate();}}
      }));
    }
    if(!$('cloudList').childElementCount)$('cloudList').append(node('p','No accessible PassSphere backups.','muted'));
    notify('');
  }catch(e){if(ticket===epoch){hideCloudHistory();notify(e.message||'Drive unavailable.');}}
};
$('cloudCancel').onclick=()=>{lock('Restore cancelled.');};
$('cancelRestoreBtn').onclick=()=>{if(!session&&!busy)lock('Restore cancelled.');};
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
  if(retryBlocked()){notify('Wait before retrying.');return;}
  const ticket=epoch,salt=session.salt,original=stored;busy=true;
  let bytes;
  try{
    await openVault(original,password);
    if(ticket!==epoch||!session)return;
    bytes=await deriveRawForDevice(password,salt,session.version);
    if(ticket!==epoch||!session)return;
    const id=crypto.randomUUID();bioRequest={id,ticket,kind:'enable'};expireBio(id,ticket);
    window.PassSphereAndroid.enrollBiometric(id,salt,encodeDeviceKey(bytes));
  }catch{if(ticket===epoch){busy=false;failAttempt();notify('Biometric setup failed. Verify your passphrase.');}}
  finally{bytes?.fill(0);}
};
$('bioUnlock').onclick=()=>{
  if(busy||session||pending||!stored||!window.PassSphereAndroid)return;
  if(retryBlocked()){notify('Wait before retrying.');return;}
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
    session=result;clearAttempts();showVault();notify('');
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
  if(retryBlocked()){notify('Wait before retrying.');return;}
  const ticket=epoch,original=stored;busy=true;
  try{
    const verified=await openVault(original,old);
    const salt=newSalt(),key=await derive(next,salt,CURRENT_VERSION);
    const raw=await seal(verified.items,key,salt,CURRENT_VERSION);
    if(ticket!==epoch||!session||Date.now()-last>=idleMs())return;
    await write(raw,original,ticket);clearAttempts();window.PassSphereAndroid?.disableBiometric?.();void automaticBackup(raw);lock('Passphrase changed. Unlock with the new passphrase.');
  }catch{if(ticket===epoch){failAttempt();notify('Could not change the passphrase. No changes made.');}}
  finally{if(ticket===epoch)busy=false;}
};
function showVault(){
  $('gate').hidden=true;$('workspace').hidden=false;$('status').textContent='Unlocked';touchIdle();refreshIdle();render();refreshBackup();refreshBio();
  if(!cloudConnecting)cloudConnectMessage='';
  showDriveGateStatus();
  if(reopenCloudAfterConnect&&cloudAvailable()){reopenCloudAfterConnect=false;$('cloudPanel').hidden=false;void refreshCloud();}
}
async function write(raw,expected,ticket){
  if(!storageOk)throw Error('Storage unavailable');
  await commitCiphertext({storage:localStorage,key:keyName,raw,expected,valid:()=>ticket===epoch&&storageOk&&!document.hidden&&(!session||Date.now()-last<idleMs()),
    locks:navigator.locks,singleInstance:!!(window.PassSphereDesktop||window.PassSphereAndroid)});
  if(ticket!==epoch)throw Error('Vault operation cancelled');
  stored=raw;
}
$('unlockForm').addEventListener('submit',async e=>{
  e.preventDefault();if(busy||!storageOk)return;
  if(retryBlocked()){notify('Please wait before trying again.');return;}
  const password=$('master').value, confirmation=$('confirm').value,currentPassword=$('currentMaster').value;
  $('master').value='';$('confirm').value='';$('currentMaster').value='';$('masterStrength').textContent='';
  const original=stored, candidate=pending, ticket=++epoch;
  busy=true;gate();notify('Checking vault…');
  try{
    let result;
    if(candidate||original){
      if(candidate&&original){await openVault(original,currentPassword);if(ticket!==epoch||document.hidden||read()!==original)return;}
      result=await openVault(candidate||original,password);
      if(ticket!==epoch||document.hidden||read()!==original)return;
      if(candidate&&original&&!await confirmAction('Replace the local vault with this verified backup? Export the current encrypted vault first if needed.')){pending=null;notify('Restore cancelled.');return;}
      if(candidate||result.version!==CURRENT_VERSION){
        let raw=candidate;
        if(result.version!==CURRENT_VERSION){
          const salt=newSalt(),key=await derive(password,salt,CURRENT_VERSION);
          raw=await seal(result.items,key,salt,CURRENT_VERSION);
          result={...result,salt,key,version:CURRENT_VERSION};
        }
        if(ticket!==epoch||document.hidden)return;
        await write(raw,original,ticket);window.PassSphereAndroid?.disableBiometric?.();
      }
    }else{
      if(password.length<16||password!==confirmation)throw Error('Choose a matching passphrase of 16 or more characters.');
      const salt=newSalt(), k=await derive(password,salt,CURRENT_VERSION);
      const raw=await seal([],k,salt,CURRENT_VERSION);
      if(ticket!==epoch||document.hidden)return;
      await write(raw,null,ticket);result={key:k,salt,version:CURRENT_VERSION,items:[]};
    }
    if(ticket!==epoch||document.hidden)return;session=result;pending=null;clearAttempts();showVault();hideCloudHistory();notify('');if(stored!==original)void automaticBackup(stored);
  }catch(err){
    if(ticket!==epoch)return;
    if(candidate||original){failAttempt();notify('Unable to unlock or restore. Check the passphrase and vault file.');}
    else notify(err.message);
  }finally{if(ticket===epoch){busy=false;if(!session)gate();}}
});
$('restoreBtn').onclick=()=>{if(!busy){if(window.PassSphereAndroid?.importEncrypted){window.PassSphereAndroid.importEncrypted();}else $('importFile').click();}};
window.addEventListener('passsphere-import',e=>{const raw=window.PassSphereAndroid?.takeImportResult?.();if(session||busy||typeof raw!=='string')return;try{pending=JSON.stringify(parseEnvelope(raw));notify('Backup selected. Enter its master passphrase.');gate();}catch{notify('Invalid or unsupported backup file.');}});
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
  const query=$('search').value,list=$('entries'),category=$('categoryFilter').value;
  list.replaceChildren();$('count').textContent=String(session.items.length);
  $('categoryFilter').replaceChildren(new Option('All categories',''),...categories(session.items).map(c=>new Option(c,c)));
  $('categoryFilter').value=categories(session.items).includes(category)?category:'';
  const filtered=filterEntries(session.items,{query,category:$('categoryFilter').value,favorites:favoritesOnly,sort:$('sortFilter').value});
  $('matches').textContent=filtered.length+' of '+session.items.length+' entries';
  const h=health(session.items);$('health').textContent=h.weak+' potentially weak · '+h.reused+' reused';
  for(const item of filtered){
    const row=node('article',undefined,'entry'), info=node('div',undefined,'entry-info'), actions=node('div',undefined,'entry-actions');
    info.append(node('strong',item.title),node('small',[item.username,item.category].filter(Boolean).join(' · ')||'Private entry'));
    if(item.url)info.append(node('small',item.url,'domain'));
    const star=button(item.favorite?'★':'☆',()=>toggleFavorite(item.id));star.className='star';star.setAttribute('aria-label',item.favorite?'Remove favorite':'Add favorite');star.setAttribute('aria-pressed',String(!!item.favorite));
    actions.append(star,button('Copy login',()=>copy(item.id,'username')),button('Copy password',()=>copy(item.id,'password')),button('Edit',()=>edit(item.id)),button('Delete',()=>remove(item.id)));
    if((globalThis.browser||globalThis.chrome)?.scripting?.executeScript&&safeOrigin(item.url))actions.prepend(button('Fill current tab',()=>fill(item.id)));
    row.append(info,actions);list.append(row);
  }
  if(!list.childElementCount)list.append(node('div',query||favoritesOnly||category?'No matching entries.':'No entries yet. Create your first login.','empty'));
}
async function toggleFavorite(id){if(session&&!busy)await save(session.items.map(i=>i.id===id?{...i,favorite:!i.favorite}:i),true,false);}
async function markAccess(id){if(session&&!busy)await save(session.items.map(i=>i.id===id?{...i,accessed:Date.now()}:i),true,false);}
$('categoryFilter').onchange=render;$('sortFilter').onchange=render;
$('favoriteBtn').onclick=()=>{if(!session)return;clearForm();clearRotate();clearBio();clearPanels();notify('');favoritesOnly=!favoritesOnly;$('favoriteBtn').setAttribute('aria-pressed',String(favoritesOnly));$('favoriteBtn').classList.toggle('selected',favoritesOnly);render();};
async function fill(id){
  if(!session||busy)return;
  const item=session.items.find(i=>i.id===id);
  if(!item||!safeOrigin(item.url)||!item.password)return;
  if(!await confirmAction('Fill this entry only on the exact HTTPS origin '+safeOrigin(item.url)+'? The site can access values you fill.'))return;
  if(!session)return;
  try{
    const ticket=epoch;const result=await fillActive(item,()=>!!session&&epoch===ticket);
    if(ticket!==epoch||!session)return;
    if(result==='filled')void markAccess(id);
    notify(result==='filled'?'Filled selected fields. Review the form before submitting.':result==='origin'?'Active tab does not match this entry’s HTTPS origin.':'A supported same-origin login form was not found; use manual copy.');
  }catch{notify('Autofill unavailable on this page. Use manual copy.');}
}
async function copy(id,field){
  const ticket=epoch,value=session?.items.find(i=>i.id===id)?.[field];
  if(value===undefined)return;
  try{if(window.PassSphereDesktop?.copySecret){await window.PassSphereDesktop.copySecret(value);notify('Copied. PassSphere will attempt to clear unchanged clipboard text after 30 seconds.');}else if(window.PassSphereAndroid?.copySecret){window.PassSphereAndroid.copySecret(value);notify('Copied. Android will attempt to clear the clipboard after 30 seconds.');}else{await navigator.clipboard.writeText(value);notify('Copied. Your system clipboard may retain this value.');}if(ticket===epoch&&session)void markAccess(id);}
  catch{notify('Clipboard unavailable. Open the entry to copy manually.');}
}
function edit(id=null){
  if(!session||busy)return;clearForm();clearRotate();clearBio();clearPanels();editing=id;
  const item=session.items.find(i=>i.id===id);
  for(const f of fields)$(f).value=item?.[f]||'';
  $('editorTitle').textContent=id?'Edit entry':'New entry';$('editor').hidden=false;$('title').focus();
}
async function save(items,quiet=false,backup=true){
  if(!session||busy)return false;
  const ticket=epoch, {key,salt,version}=session, original=stored;
  busy=true;
  try{
    const raw=await seal(items,key,salt,version);
    if(ticket!==epoch||!session||Date.now()-last>=idleMs())return false;
    await write(raw,original,ticket);if(ticket!==epoch||!session)return false;session.items=items;render();if(!quiet)notify('Vault saved.');if(backup)void automaticBackup(raw);return true;
  }catch{if(ticket===epoch)notify('Unable to save. No changes written.');return false;}
  finally{if(ticket===epoch)busy=false;}
}
$('entryForm').onsubmit=async e=>{
  e.preventDefault();if(!session||busy)return;
  const previous=session.items.find(i=>i.id===editing);const item={id:editing||crypto.randomUUID(),favorite:!!previous?.favorite,accessed:previous?.accessed||0};
  for(const f of fields)item[f]=$(f).value;
  if(!item.title.trim()){notify('Enter a title.');return;}
  const site=(i)=>safeOrigin(i.url)||i.title.trim().toLocaleLowerCase();
  if(item.username&&session.items.some(i=>i.id!==editing&&site(i)===site(item)&&i.username.trim().toLocaleLowerCase()===item.username.trim().toLocaleLowerCase())&&!await confirmAction('An entry with this website and username already exists. Save another entry?'))return;
  const next=editing?session.items.map(i=>i.id===editing?item:i):[...session.items,item];
  if(await save(next))clearForm();
};
async function remove(id){
  if(!session||busy||!await confirmAction('Delete this entry?'))return;
  if(await save(session.items.filter(i=>i.id!==id)))clearForm();
}
$('addBtn').onclick=()=>edit();$('closeEditor').onclick=clearForm;
$('allBtn').onclick=()=>{clearForm();clearRotate();clearBio();clearPanels();favoritesOnly=false;$('favoriteBtn').setAttribute('aria-pressed','false');$('favoriteBtn').classList.remove('selected');$('categoryFilter').value='';$('search').value='';render();};
$('search').oninput=render;$('lockBtn').onclick=()=>lock();
function strength(value){if(!value)return '';if(value.length<12)return 'Short password — consider a longer generated password.';if(value.length<16)return 'Consider at least 16 random characters.';return 'Length is good; randomness and uniqueness still matter.';}
$('master').oninput=()=>{$('masterStrength').textContent=stored||pending?'':strength($('master').value);};
$('password').oninput=()=>{$('entryStrength').textContent=strength($('password').value);};
$('generate').onclick=()=>{if(session){$('password').value=generate();$('entryStrength').textContent=strength($('password').value);}};
$('reveal').onclick=()=>{if(session){const p=$('password');p.type=p.type==='password'?'text':'password';$('reveal').textContent=p.type==='password'?'Show':'Hide';}};
async function exportBackup(){
  if(!session||busy||!stored)return;
  let raw;try{raw=JSON.stringify(parseEnvelope(stored));}catch{notify('Invalid encrypted vault; export blocked.');return;}
  if(window.PassSphereDesktop?.exportBackup){
    const ticket=epoch;
    try{const result=await window.PassSphereDesktop.exportBackup(raw);checkIdle();if(ticket===epoch)notify(result==='saved'?'Encrypted backup saved.':result==='cancelled'?'Backup cancelled.':'Backup failed; choose a new file name.');}catch{if(ticket===epoch)notify('Encrypted backup failed.');}
    return;
  }
  if(window.PassSphereAndroid?.exportEncrypted){window.PassSphereAndroid.exportEncrypted(raw);}
  else{
    const url=URL.createObjectURL(new Blob([raw],{type:'application/json'})), a=document.createElement('a');
    a.href=url;a.download='PassSphere-'+new Date().toISOString().slice(0,10)+'.passsphere';a.click();setTimeout(()=>URL.revokeObjectURL(url),30000);
  }
  notify('Encrypted backup prepared. Choose your Drive folder or upload the file to Google Drive.');
}
$('backupBtn').onclick=()=>{if(session)exportBackup();};
for(const type of ['pointerdown','keydown','touchstart'])document.addEventListener(type,e=>{if(e.isTrusted&&session){if(Date.now()-last>=idleMs())lock();else touchIdle();}},{capture:true,passive:true});
setInterval(()=>{checkIdle();updateAttemptStatus();},250);
document.addEventListener('visibilitychange',()=>{if(document.hidden&&(session||busy)&&!window.PassSphereDesktop&&!window.PassSphereAndroid)lock();else checkIdle();});
window.addEventListener('pagehide',()=>lock());
window.addEventListener('storage',e=>{if(e.key===keyName||e.key===null){stored=read();lock('Vault changed in another window.');}});
window.addEventListener('passsphere-resume',()=>{checkIdle();if(session&&!$('cloudPanel').hidden)void refreshCloud();else showDriveGateStatus();});
window.addEventListener('passsphere-lock',()=>{if(session||busy)lock();});
loadAttempts();gate();if(!storageOk)notify('Local secure storage is unavailable. Vault disabled.');
