const {contextBridge,ipcRenderer}=require('electron');
contextBridge.exposeInMainWorld('PassSphereDesktop',Object.freeze({
  confirmAction:message=>ipcRenderer.invoke('vault:confirm',message),
  exportBackup:raw=>ipcRenderer.invoke('backup:export',raw),
  chooseBackupFolder:()=>ipcRenderer.invoke('backup:choose'),
  disableBackup:()=>ipcRenderer.invoke('backup:disable'),
  backupStatus:()=>ipcRenderer.invoke('backup:status'),
  writeBackup:raw=>ipcRenderer.invoke('backup:write',raw),
  driveRequest:(action,payload,connection)=>ipcRenderer.invoke('drive:request',action,payload,connection),
  copySecret:value=>ipcRenderer.invoke('clipboard:copy',value)
}));
