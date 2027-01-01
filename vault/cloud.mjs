const waiting=new Map();
export const cloudAvailable=()=>!!(window.PassSphereDesktop?.driveRequest||window.PassSphereAndroid?.driveRequest);
window.addEventListener('passsphere-drive',e=>{
  const id=e.detail?.id, item=waiting.get(id);
  if(!item)return;
  waiting.delete(id);clearTimeout(item.timer);
  try{item.resolve(JSON.parse(window.PassSphereAndroid.takeDriveResult(id)));}
  catch{item.resolve({ok:false,error:'Drive response unavailable'});}
});
export function cloudRequest(action,payload='',connection=''){
  if(window.PassSphereDesktop?.driveRequest)return window.PassSphereDesktop.driveRequest(action,payload,connection);
  if(!window.PassSphereAndroid?.driveRequest)return Promise.resolve({ok:false,error:'Drive API unavailable on this platform'});
  return new Promise(resolve=>{
    const id=crypto.randomUUID();
    const timer=setTimeout(()=>{waiting.delete(id);resolve({ok:false,error:'Drive operation timed out'});},190000);
    waiting.set(id,{resolve,timer});
    try{window.PassSphereAndroid.driveRequest(id,action,payload,connection);}
    catch{waiting.delete(id);clearTimeout(timer);resolve({ok:false,error:'Drive unavailable'});}
  });
}
