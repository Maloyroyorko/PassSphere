const {contextBridge,ipcRenderer}=require('electron');
contextBridge.exposeInMainWorld('PassSphereDesktop',Object.freeze({
  chooseBackupFolder:()=>ipcRenderer.invoke('backup:choose'),
  disableBackup:()=>ipcRenderer.invoke('backup:disable'),
  backupStatus:()=>ipcRenderer.invoke('backup:status'),
  writeBackup:raw=>ipcRenderer.invoke('backup:write',raw),
  driveRequest:(action,payload)=>ipcRenderer.invoke('drive:request',action,payload),
  copySecret:value=>ipcRenderer.invoke('clipboard:copy',value)
}));
