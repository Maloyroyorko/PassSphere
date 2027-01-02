const http=require('node:http');
const {randomBytes,createHash,timingSafeEqual}=require('node:crypto');
const SCOPE='https://www.googleapis.com/auth/drive.file';
const AUTH='https://accounts.google.com/o/oauth2/v2/auth';
const TOKEN='https://oauth2.googleapis.com/token';
const UPLOAD='https://www.googleapis.com/upload/drive/v3/files?uploadType=multipart&fields=id%2Cname%2Cparents%2Csize';
const random=()=>randomBytes(32).toString('base64url');
function credentials(raw){
  if(typeof raw!=='string'||raw.length>65536)throw Error('Invalid OAuth configuration');
  const c=JSON.parse(raw).installed;
  if(!c||typeof c.client_id!=='string'||!/^[a-zA-Z0-9_-]+\.apps\.googleusercontent\.com$/.test(c.client_id)||typeof c.client_secret!=='string'||!/^[a-zA-Z0-9_-]{1,512}$/.test(c.client_secret))throw Error('Choose a Google Desktop OAuth client JSON');
  return {client_id:c.client_id,client_secret:c.client_secret};
}
function authUrl(c,redirect,state,verifier){
  const u=new URL(AUTH);
  u.search=new URLSearchParams({client_id:c.client_id,redirect_uri:redirect,response_type:'code',scope:SCOPE,state,code_challenge:createHash('sha256').update(verifier).digest('base64url'),code_challenge_method:'S256',access_type:'online',prompt:'select_account'}).toString();
  return u.href;
}
function equal(a,b){if(typeof a!=='string'||typeof b!=='string')return false;const x=Buffer.from(a),y=Buffer.from(b);return x.length===y.length&&timingSafeEqual(x,y);}
async function authorize(c,openExternal){
  const state=random(),verifier=random();
  let finish=()=>{},redirect='',expectedHost='';
  const server=http.createServer({maxHeaderSize:8192},(req,res)=>{
    const reply=(status,message)=>{res.writeHead(status,{'Content-Type':'text/plain; charset=utf-8','Cache-Control':'no-store','Content-Security-Policy':"default-src 'none'",'Referrer-Policy':'no-referrer','X-Content-Type-Options':'nosniff','Connection':'close'});res.end(message);};
    if(req.method!=='GET'||req.headers.host!==expectedHost||!req.url?.startsWith('/'))return reply(400,'Invalid callback.');
    let u;try{u=new URL(req.url,redirect);}catch{return reply(400,'Invalid callback.');}
    if(u.pathname!=='/oauth/callback'||u.origin!==new URL(redirect).origin||u.searchParams.getAll('state').length!==1||!equal(u.searchParams.get('state'),state))return reply(400,'Invalid callback.');
    const code=u.searchParams.get('code');
    if(u.searchParams.has('error')||u.searchParams.getAll('code').length!==1||!code||code.length>4096){reply(400,'Authorization cancelled. Return to PassSphere.');finish(Error('Authorization cancelled'));return;}
    reply(200,'Authorization response received. Return to PassSphere. The app will verify the connection; unlock your vault if needed.');finish(null,code);
  });
  server.requestTimeout=10000;server.headersTimeout=10000;
  await new Promise((resolve,reject)=>{server.once('error',reject);server.listen(0,'127.0.0.1',resolve);});
  expectedHost='127.0.0.1:'+server.address().port;
  redirect='http://'+expectedHost+'/oauth/callback';
  let code;
  try{
    code=await new Promise((resolve,reject)=>{
      const timer=setTimeout(()=>finish(Error('Authorization timed out')),180000);
      let done=false;finish=(err,value)=>{if(done)return;done=true;clearTimeout(timer);err?reject(err):resolve(value);};
      server.on('error',finish);
      Promise.resolve().then(()=>openExternal(authUrl(c,redirect,state,verifier))).catch(()=>finish(Error('Browser unavailable')));
    });
  }finally{server.close();server.closeAllConnections();}
  const response=await fetch(TOKEN,{method:'POST',redirect:'error',signal:AbortSignal.timeout(20000),headers:{'Content-Type':'application/x-www-form-urlencoded'},body:new URLSearchParams({...c,code,code_verifier:verifier,redirect_uri:redirect,grant_type:'authorization_code'})});
  if(!response.ok)throw Error('OAuth exchange failed');
  const result=JSON.parse(await bounded(response,65536));
  if(typeof result.access_token!=='string'||!result.access_token.length||result.access_token.length>8192||String(result.token_type).toLowerCase()!=='bearer'||(result.scope&&result.scope.trim()!==SCOPE))throw Error('Invalid OAuth response');
  return result.access_token;
}
async function upload(raw,token,request=fetch){
  const {parseEnvelope}=await import('../vault/crypto.mjs');
  const canonical=JSON.stringify(parseEnvelope(raw));
  if(canonical!==raw)throw Error('Noncanonical encrypted vault');
  const folder=await backupFolder(token,request);
  const boundary='passsphere_'+random(),name='PassSphere-'+new Date().toISOString().replace(/[:.]/g,'-')+'.passsphere';
  const metadata=JSON.stringify({name,mimeType:'application/json',parents:[folder],appProperties:{passsphere:'vault-v1'}});
  const body='--'+boundary+'\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n'+metadata+'\r\n--'+boundary+'\r\nContent-Type: application/json\r\n\r\n'+canonical+'\r\n--'+boundary+'--\r\n';
  const response=await request(UPLOAD,{method:'POST',redirect:'error',signal:AbortSignal.timeout(30000),headers:{Authorization:'Bearer '+token,'Content-Type':'multipart/related; boundary='+boundary},body});
  if(!response.ok)throw await driveError(response,'upload');
  const result=JSON.parse(await bounded(response,65536));
  if(!validId(result.id)||result.name!==name||!Array.isArray(result.parents)||!result.parents.includes(folder)||String(result.size)!==String(Buffer.byteLength(canonical,'utf8')))throw Error('Drive did not confirm the uploaded file metadata');
  return {id:result.id,name:result.name};
}
const FILES='https://www.googleapis.com/drive/v3/files';
class DriveRequestError extends Error {}
async function driveError(response,stage){
  const status=Number.isInteger(response.status)?response.status:0;
  let reasons=[];
  try{const data=JSON.parse(await bounded(response,65536,true));reasons=[...(Array.isArray(data.error?.errors)?data.error.errors:[]),...(Array.isArray(data.error?.details)?data.error.details:[])].map(e=>e?.reason);}catch{}
  const disabled=reasons.includes('accessNotConfigured')||reasons.includes('SERVICE_DISABLED');
  const detail=disabled?'Google Drive API is disabled in the OAuth project. Enable it in Google Cloud Console.':status===401?'Authorization expired; reconnect Google Drive.':status===403?'Google refused access. Check Drive API, OAuth permissions and project quota.':status===400?'Google rejected the request.':status===429?'Google Drive rate limit reached; try again later.':status>=500?'Google Drive temporarily unavailable; try again later.':'Drive request could not be completed.';
  return new DriveRequestError('Drive '+stage+' failed (HTTP '+status+'). '+detail);
}
async function bounded(response,limit,allowError=false){
  if(!response.ok&&!allowError)throw await driveError(response,'file request');
  if(!response.body)throw Error('Invalid response');
  const reader=response.body.getReader();let size=0;const chunks=[];
  try{while(true){const {done,value}=await reader.read();if(done)break;size+=value.length;if(size>limit)throw Error('Drive response exceeds limit');chunks.push(Buffer.from(value));}}
  finally{await reader.cancel().catch(()=>{});}
  return Buffer.concat(chunks).toString('utf8');
}
const validId=id=>typeof id==='string'&&/^[A-Za-z0-9_-]{1,256}$/.test(id);
async function backupFolder(token,request=fetch){
  const headers={Authorization:'Bearer '+token};
  const u=new URL(FILES);
  u.search=new URLSearchParams({q:"trashed = false and 'root' in parents and mimeType = 'application/vnd.google-apps.folder' and appProperties has { key='passsphere' and value='backups-v1' }",fields:'files(id)',pageSize:'100',orderBy:'createdTime'}).toString();
  const response=await request(u.href,{headers,redirect:'error',signal:AbortSignal.timeout(20000)});
  if(!response.ok)throw await driveError(response,'backup folder lookup');
  const data=JSON.parse(await bounded(response,65536));
  if(!Array.isArray(data.files))throw Error('Invalid folder response');
  if(data.files.length){if(!validId(data.files[0].id))throw Error('Invalid folder ID');return data.files[0].id;}
  const result=JSON.parse(await bounded(await request(FILES+'?fields=id',{method:'POST',headers:{...headers,'Content-Type':'application/json'},redirect:'error',signal:AbortSignal.timeout(20000),body:JSON.stringify({name:'PassSphere Backups',mimeType:'application/vnd.google-apps.folder',appProperties:{passsphere:'backups-v1'}})}),65536));
  if(!validId(result.id))throw Error('Invalid folder ID');return result.id;
}
async function list(token,request=fetch){
  const u=new URL(FILES);
  u.search=new URLSearchParams({q:"trashed = false and name contains 'PassSphere-' and name contains '.passsphere'",fields:'files(id,name,modifiedTime,size),nextPageToken',pageSize:'100',orderBy:'modifiedTime desc'}).toString();
  const response=await request(u.href,{redirect:'error',signal:AbortSignal.timeout(20000),headers:{Authorization:'Bearer '+token}});
  const data=JSON.parse(await bounded(response,250000));
  return (data.files||[]).filter(f=>typeof f.id==='string'&&/^[A-Za-z0-9_-]{1,256}$/.test(f.id)&&typeof f.name==='string'&&f.name.startsWith('PassSphere-')&&f.name.endsWith('.passsphere')&&Number.isSafeInteger(Number(f.size))&&Number(f.size)>0&&Number(f.size)<=2000000).map(f=>({id:f.id,name:f.name.slice(0,180),modified:String(f.modifiedTime||'').slice(0,40)}));
}
async function download(token,id,request=fetch){
  if(typeof id!=='string'||!/^[A-Za-z0-9_-]{1,256}$/.test(id))throw Error('Invalid file ID');
  const response=await request(FILES+'/'+encodeURIComponent(id)+'?alt=media',{redirect:'error',signal:AbortSignal.timeout(30000),headers:{Authorization:'Bearer '+token}});
  const raw=await bounded(response,2000000);
  const {parseEnvelope}=await import('../vault/crypto.mjs');
  return JSON.stringify(parseEnvelope(raw));
}
async function revoke(token,request=fetch){
  const response=await request('https://oauth2.googleapis.com/revoke',{method:'POST',redirect:'error',signal:AbortSignal.timeout(15000),headers:{'Content-Type':'application/x-www-form-urlencoded'},body:new URLSearchParams({token})});
  return response.ok;
}
module.exports={credentials,authUrl,authorize,upload,list,download,revoke,backupFolder,DriveRequestError};
