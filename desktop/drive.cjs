const http=require('node:http');
const {randomBytes,createHash,timingSafeEqual}=require('node:crypto');
const SCOPE='https://www.googleapis.com/auth/drive.file';
const AUTH='https://accounts.google.com/o/oauth2/v2/auth';
const TOKEN='https://oauth2.googleapis.com/token';
const UPLOAD='https://www.googleapis.com/upload/drive/v3/files?uploadType=multipart&fields=id';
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
    reply(200,'Authorization received. Close this tab and return to PassSphere.');finish(null,code);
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
  const result=await response.json();
  if(typeof result.access_token!=='string'||result.access_token.length>8192||String(result.token_type).toLowerCase()!=='bearer'||(result.scope&&!result.scope.split(' ').includes(SCOPE)))throw Error('Invalid OAuth response');
  return result.access_token;
}
async function upload(raw,token,request=fetch){
  const {parseEnvelope}=await import('../vault/crypto.mjs');
  const canonical=JSON.stringify(parseEnvelope(raw));
  if(canonical!==raw)throw Error('Noncanonical encrypted vault');
  const boundary='passsphere_'+random(),name='PassSphere-'+new Date().toISOString().replace(/[:.]/g,'-')+'.passsphere';
  const metadata=JSON.stringify({name,mimeType:'application/json'});
  const body='--'+boundary+'\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n'+metadata+'\r\n--'+boundary+'\r\nContent-Type: application/json\r\n\r\n'+canonical+'\r\n--'+boundary+'--\r\n';
  const response=await request(UPLOAD,{method:'POST',redirect:'error',signal:AbortSignal.timeout(30000),headers:{Authorization:'Bearer '+token,'Content-Type':'multipart/related; boundary='+boundary},body});
  if(!response.ok)throw Error('Drive upload failed');
  const result=await response.json();
  if(typeof result.id!=='string'||!result.id)throw Error('Drive did not confirm the upload');
  return true;
}
module.exports={credentials,authUrl,authorize,upload};
