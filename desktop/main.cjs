const {app,BrowserWindow,powerMonitor,session,dialog,ipcMain,shell,clipboard}=require('electron');
const path=require('node:path');
const {pathToFileURL}=require('node:url');
const fs=require('node:fs/promises');
const {randomUUID,createHash}=require('node:crypto');
app.enableSandbox();
let win, backupFolder=null, driveBusy=false,driveToken=null,driveConnection=null,driveFileIds=new Set(),driveGeneration=0;
const drive=require('./drive.cjs');
const {loadClient}=require('./oauth-client.cjs');
const publicClient=loadClient();
let dialogDepth=0,dialogGraceUntil=0;
function signalLock(){if(win&&!win.isDestroyed())win.webContents.executeJavaScript("window.dispatchEvent(new Event('passsphere-lock'))").catch(()=>{});}
async function nativeDialog(operation){
  dialogDepth++;
  try{return await operation();}
  finally{
    dialogDepth--;dialogGraceUntil=Date.now()+350;
    // Allow the system dialog to return focus before checking a genuine departure.
    setTimeout(()=>{if(!dialogDepth&&win&&!win.isDestroyed()&&!win.isFocused())signalLock();},350).unref();
  }
}

const settings=()=>path.join(app.getPath('userData'),'backup-folder.json');
const vaultURL=pathToFileURL(path.join(__dirname,'../vault/index.html')).href;
const trusted=e=>win&&!win.isDestroyed()&&e.sender===win.webContents&&e.senderFrame===win.webContents.mainFrame&&e.senderFrame.url===vaultURL;
async function canonicalEnvelope(raw){
  try{const {parseEnvelope}=await import('../vault/crypto.mjs');return JSON.stringify(parseEnvelope(raw));}catch{return null;}
}
async function registerBackup(){
  try{const config=JSON.parse(await fs.readFile(settings(),'utf8'));if(typeof config.folder==='string'&&path.isAbsolute(config.folder))backupFolder=config.folder;}catch{}
  ipcMain.handle('backup:status',e=>trusted(e)&&!!backupFolder);
  ipcMain.handle('vault:confirm',async(e,message)=>{
    if(!trusted(e)||typeof message!=='string'||message.length>600)return false;
    const result=await nativeDialog(()=>dialog.showMessageBox(win,{type:'question',title:'PassSphere',message,buttons:['Cancel','Continue'],defaultId:0,cancelId:0}));
    return result.response===1;
  });
  ipcMain.handle('backup:export',async(e,raw)=>{
    if(!trusted(e))return 'failed';
    const canonical=await canonicalEnvelope(raw);if(!canonical||!trusted(e))return 'failed';
    try{
      const result=await nativeDialog(()=>dialog.showSaveDialog(win,{title:'Save encrypted PassSphere backup',defaultPath:'PassSphere-'+new Date().toISOString().replace(/[:.]/g,'-')+'.passsphere',filters:[{name:'Encrypted vault',extensions:['passsphere']}]}));
      if(result.canceled||!result.filePath)return 'cancelled';
      await fs.writeFile(result.filePath,canonical,{flag:'wx',mode:0o600});return 'saved';
    }catch{return 'failed';}
  });
  ipcMain.handle('backup:choose',async e=>{
    if(!trusted(e))return false;
    const result=await nativeDialog(()=>dialog.showOpenDialog(win,{title:'Choose a Google Drive synced backup folder',properties:['openDirectory','createDirectory']}));
    if(result.canceled||!result.filePaths[0])return false;
    const folder=result.filePaths[0];
    await fs.writeFile(settings(),JSON.stringify({folder}),{mode:0o600});
    backupFolder=folder;return true;
  });
  ipcMain.handle('backup:disable',async e=>{
    if(!trusted(e))return false;
    await fs.rm(settings(),{force:true});backupFolder=null;return true;
  });
  let copyGeneration=0,clipboardDigest=null;
  const clearCopied=()=>{try{if(clipboardDigest&&createHash('sha256').update(clipboard.readText()).digest('hex')===clipboardDigest)clipboard.clear();}catch{}finally{clipboardDigest=null;}};
  app.on('before-quit',clearCopied);
  ipcMain.handle('clipboard:copy', (e,value)=>{
    if(!trusted(e)||typeof value!=='string'||value.length>4096)throw Error('Invalid copy');
    clipboard.writeText(value);
    const generation=++copyGeneration;
    clipboardDigest=createHash('sha256').update(value).digest('hex');
    setTimeout(()=>{if(generation===copyGeneration)clearCopied();},30000).unref();
    return true;
  });
  ipcMain.handle('drive:request',async(e,action,payload,connection)=>{
    if(!trusted(e))return {ok:false,error:'Unavailable'};
    if(action==='status')return {ok:true,connected:!!driveToken,connection:driveConnection,oauthMode:publicClient?'public':'custom'};
    if(action==='disconnect'){
      const token=driveToken;driveToken=null;driveConnection=null;driveFileIds.clear();driveGeneration++;
      if(!token)return {ok:true};
      try{return {ok:await drive.revoke(token),error:'Disconnected locally; revoke access in Google Account settings if needed.'};}
      catch{return {ok:false,error:'Disconnected locally; revoke access in Google Account settings if needed.'};}
    }
    if(driveBusy)return {ok:false,error:'Another Drive operation is in progress'};
    driveBusy=true;const generation=driveGeneration;
    try{
      if(action==='connect'){
        if(driveToken)return {ok:true};
        const agreed=await nativeDialog(()=>dialog.showMessageBox(win,{type:'question',buttons:['Cancel','Continue'],defaultId:0,cancelId:0,title:'Google Drive backup',message:'Authorize PassSphere encrypted backups?',detail:publicClient?'Continue in your browser with your own Google account. PassSphere requests only access to its Drive files.':'This developer build requires a Desktop OAuth client JSON. Tokens are held in memory for this session.'}));
        if(agreed.response!==1)return {ok:false,error:'Connection cancelled'};
        let config=publicClient;
        if(!config){
        const chosen=await nativeDialog(()=>dialog.showOpenDialog(win,{title:'Select Google Desktop OAuth client JSON',properties:['openFile'],filters:[{name:'OAuth client JSON',extensions:['json']}]}));
        if(chosen.canceled||!chosen.filePaths[0])return {ok:false,error:'Connection cancelled'};
        const file=await fs.open(chosen.filePaths[0],'r');
        try{
          const stat=await file.stat();if(!stat.isFile()||stat.size>65536)throw Error('Invalid OAuth file');
          const buf=Buffer.alloc(65537);
          try{const {bytesRead}=await file.read(buf,0,buf.length,0);if(bytesRead>65536)throw Error('Invalid OAuth file');config=drive.credentials(buf.subarray(0,bytesRead).toString('utf8'));}
          finally{buf.fill(0);}
        }finally{await file.close();}
        }
        const token=await drive.authorize(config,url=>shell.openExternal(url));
        await drive.list(token); // Read-only Drive API check before reporting a usable connection.
        if(generation!==driveGeneration){await drive.revoke(token).catch(()=>{});return {ok:false,error:'Connection cancelled'};}
        driveToken=token;driveConnection=randomUUID();return {ok:true};
      }
      if(!driveToken)return {ok:false,error:'Reconnect Google Drive'};
      const token=driveToken;
      if(action==='upload'){
        if(!driveConnection||connection!==driveConnection)return {ok:false,error:'Drive connection changed; authorize again'};
        const canonical=await canonicalEnvelope(payload);
        if(!canonical||generation!==driveGeneration||token!==driveToken||connection!==driveConnection)return {ok:false,error:'Invalid encrypted snapshot or disconnected'};
        const receipt=await drive.upload(canonical,token);return generation===driveGeneration&&token===driveToken?{ok:true,receipt}:{ok:false,error:'Disconnected'};
      }
      if(action==='list'){
        const files=await drive.list(token);if(generation!==driveGeneration)return {ok:false,error:'Disconnected'};
        driveFileIds=new Set(files.map(f=>f.id));return {ok:true,files};
      }
      if(action==='download'&&driveFileIds.has(payload)){
        const raw=await drive.download(token,payload);if(generation!==driveGeneration)return {ok:false,error:'Disconnected'};
        return {ok:true,raw};
      }
      return {ok:false,error:'Unsupported Drive action'};
    }catch(err){if(action!=='connect'&&generation===driveGeneration){driveToken=null;driveConnection=null;driveFileIds.clear();driveGeneration++;}return {ok:false,error:err instanceof drive.DriveRequestError?err.message:'Drive operation failed; reconnect or try again later.'};}
    finally{driveBusy=false;}
  });
  ipcMain.handle('backup:write',async(e,raw)=>{
    if(!trusted(e))return 'failed';
    const canonical=await canonicalEnvelope(raw);if(!canonical||!trusted(e))return 'failed';
    const folder=backupFolder;if(!folder)return 'disabled';
    try{
      const name='PassSphere-'+new Date().toISOString().replace(/[:.]/g,'-')+'-'+randomUUID()+'.passsphere';
      await fs.writeFile(path.join(folder,name),canonical,{flag:'wx',mode:0o600});return 'saved';
    }catch{return 'failed';}
  });
}
if(!app.requestSingleInstanceLock())app.quit();
app.on('second-instance',()=>{if(win){if(win.isMinimized())win.restore();win.focus();}});
app.whenReady().then(async()=>{
  await registerBackup();
  const ses=session.defaultSession;
  ses.setPermissionRequestHandler((wc,permission,callback)=>callback(!!win&&wc===win.webContents&&wc.getURL()===vaultURL&&permission==='clipboard-sanitized-write'));
  ses.setPermissionCheckHandler((wc,permission)=>!!win&&wc===win.webContents&&wc.getURL()===vaultURL&&permission==='clipboard-sanitized-write');
  ses.webRequest.onBeforeRequest({urls:['http://*/*','https://*/*']},(_details,callback)=>callback({cancel:true}));
  ses.on('will-download',(_event,item)=>item.cancel());
  win=new BrowserWindow({width:1050,height:760,minWidth:360,minHeight:450,title:'PassSphere',webPreferences:{nodeIntegration:false,contextIsolation:true,sandbox:true,webSecurity:true,devTools:false,preload:path.join(__dirname,'preload.cjs')}});
  win.removeMenu();
  const wc=win.webContents;
  wc.setWindowOpenHandler(()=>({action:'deny'}));
  wc.on('will-navigate',e=>e.preventDefault());
  wc.on('will-attach-webview',e=>e.preventDefault());
  powerMonitor.on('lock-screen',signalLock);powerMonitor.on('suspend',signalLock);
  win.on('blur',()=>{if(!dialogDepth&&Date.now()>=dialogGraceUntil)signalLock();});win.on('minimize',signalLock);
  win.on('focus',()=>wc.executeJavaScript("window.dispatchEvent(new Event('passsphere-resume'))").catch(()=>{}));
  win.loadFile(path.join(__dirname,'../vault/index.html'));
  win.on('closed',()=>{win=null;});
});
app.on('window-all-closed',()=>app.quit());
