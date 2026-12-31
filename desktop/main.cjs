const {app,BrowserWindow,powerMonitor,session,dialog,ipcMain}=require('electron');
const path=require('node:path');
const fs=require('node:fs/promises');
const {randomUUID}=require('node:crypto');
app.enableSandbox();
let win, backupFolder=null;
const settings=()=>path.join(app.getPath('userData'),'backup-folder.json');
const trusted=e=>win&&!win.isDestroyed()&&e.sender===win.webContents&&e.senderFrame===win.webContents.mainFrame;
function validateEnvelope(raw){
  if(typeof raw!=='string'||raw.length>2000000)return false;
  try{
    const o=JSON.parse(raw);
    return o.format==='PassSphere'&&o.version===1&&o.kdf==='PBKDF2-SHA256'&&o.iterations===600000&&o.cipher==='AES-256-GCM'&&
      Object.keys(o).sort().join(',')==='cipher,data,format,iterations,iv,kdf,salt,version'&&
      /^[A-Za-z0-9+/]{22}==$/.test(o.salt)&&/^[A-Za-z0-9+/]{16}$/.test(o.iv)&&
      typeof o.data==='string'&&o.data.length>=24&&/^[A-Za-z0-9+/]*={0,2}$/.test(o.data);
  }catch{return false;}
}
async function registerBackup(){
  try{const config=JSON.parse(await fs.readFile(settings(),'utf8'));if(typeof config.folder==='string'&&path.isAbsolute(config.folder))backupFolder=config.folder;}catch{}
  ipcMain.handle('backup:status',e=>trusted(e)&&!!backupFolder);
  ipcMain.handle('backup:choose',async e=>{
    if(!trusted(e))return false;
    const result=await dialog.showOpenDialog(win,{title:'Choose a Google Drive synced backup folder',properties:['openDirectory','createDirectory']});
    if(result.canceled||!result.filePaths[0])return false;
    const folder=result.filePaths[0];
    await fs.writeFile(settings(),JSON.stringify({folder}),{mode:0o600});
    backupFolder=folder;return true;
  });
  ipcMain.handle('backup:disable',async e=>{
    if(!trusted(e))return false;
    await fs.rm(settings(),{force:true});backupFolder=null;return true;
  });
  ipcMain.handle('backup:write',async(e,raw)=>{
    if(!trusted(e)||!validateEnvelope(raw))return 'failed';
    const folder=backupFolder;if(!folder)return 'disabled';
    try{
      const name='PassSphere-'+new Date().toISOString().replace(/[:.]/g,'-')+'-'+randomUUID()+'.passsphere';
      await fs.writeFile(path.join(folder,name),raw,{flag:'wx',mode:0o600});return 'saved';
    }catch{return 'failed';}
  });
}
if(!app.requestSingleInstanceLock())app.quit();
app.on('second-instance',()=>{if(win){if(win.isMinimized())win.restore();win.focus();}});
app.whenReady().then(async()=>{
  await registerBackup();
  const ses=session.defaultSession;
  ses.setPermissionRequestHandler((_wc,_permission,callback)=>callback(_permission==='clipboard-sanitized-write'));
  ses.setPermissionCheckHandler((_wc,permission)=>permission==='clipboard-sanitized-write');
  ses.on('will-download',(_event,item)=>{
    if(!item.getURL().startsWith('blob:file:')&&!item.getURL().startsWith('blob:null/')){item.cancel();return;}
    item.setSaveDialogOptions({title:'Save encrypted PassSphere backup',defaultPath:item.getFilename(),filters:[{name:'Encrypted vault',extensions:['passsphere']}]});
  });
  win=new BrowserWindow({width:1050,height:760,minWidth:360,minHeight:450,title:'PassSphere',webPreferences:{nodeIntegration:false,contextIsolation:true,sandbox:true,webSecurity:true,devTools:false,preload:path.join(__dirname,'preload.cjs')}});
  win.removeMenu();
  const wc=win.webContents;
  wc.setWindowOpenHandler(()=>({action:'deny'}));
  wc.on('will-navigate',e=>e.preventDefault());
  wc.on('will-attach-webview',e=>e.preventDefault());
  const lock=()=>{if(win&&!win.isDestroyed())wc.executeJavaScript("window.dispatchEvent(new Event('passsphere-lock'))").catch(()=>{});};
  powerMonitor.on('lock-screen',lock);powerMonitor.on('suspend',lock);
  win.on('blur',lock);win.on('minimize',lock);
  win.loadFile(path.join(__dirname,'../vault/index.html'));
  win.on('closed',()=>{win=null;});
});
app.on('window-all-closed',()=>app.quit());
