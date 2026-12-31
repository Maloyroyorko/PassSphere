const {contextBridge,ipcRenderer}=require('electron');
contextBridge.exposeInMainWorld('PassSphereDesktop',Object.freeze({
  chooseBackupFolder:()=>ipcRenderer.invoke('backup:choose'),
  disableBackup:()=>ipcRenderer.invoke('backup:disable'),
  backupStatus:()=>ipcRenderer.invoke('backup:status'),
  writeBackup:raw=>ipcRenderer.invoke('backup:write',raw),
  uploadDrive:raw=>ipcRenderer.invoke('drive:upload',raw)
}));
