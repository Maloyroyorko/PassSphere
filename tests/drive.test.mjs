import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import {newSalt,derive,seal} from '../vault/crypto.mjs';
import {safeOrigin,matchingOrigin} from '../vault/fill.mjs';
const {credentials,authUrl,upload}=createRequire(import.meta.url)('../desktop/drive.cjs');
const c={client_id:'test.apps.googleusercontent.com',client_secret:'synthetic-value'};
test('OAuth accepts Desktop config, ignores supplied endpoints and uses PKCE',()=>{
  assert.deepEqual(credentials(JSON.stringify({installed:{...c,auth_uri:'https://example.invalid'}})),c);
  assert.throws(()=>credentials(JSON.stringify({web:c})));
  const u=new URL(authUrl(c,'http://127.0.0.1:12345/oauth/callback','state','verifier'));
  assert.equal(u.origin,'https://accounts.google.com');assert.equal(u.searchParams.get('code_challenge_method'),'S256');
  assert.equal(u.searchParams.get('scope'),'https://www.googleapis.com/auth/drive.file');
  assert.equal(u.searchParams.get('client_secret'),null);assert.equal(u.searchParams.get('code_verifier'),null);
});
test('Drive multipart accepts only canonical encrypted snapshot and fixed endpoint',async()=>{
  const salt=newSalt(),key=await derive('synthetic-test-passphrase',salt);
  const raw=await seal([],key,salt);
  let called=0;
  const fake=async(url,options)=>{
    called++;assert.equal(new URL(url).origin,'https://www.googleapis.com');assert.equal(options.redirect,'error');
    if(called===1)return new Response(JSON.stringify({files:[{id:'folder-1'}]}));
    assert(options.body.includes('"parents":["folder-1"]'));assert(options.body.includes(raw));assert(!options.body.includes('synthetic-test-passphrase'));
    assert.equal(options.headers.Authorization,'Bearer synthetic');const metadata=JSON.parse(options.body.match(/\r\n\r\n(\{[^\r\n]+\})\r\n--/)[1]);return new Response(JSON.stringify({id:'test',name:metadata.name,parents:['folder-1'],size:String(Buffer.byteLength(raw))}));
  };
  await assert.rejects(upload('{"password":"test"}','synthetic',fake));
  assert.equal(called,0);
  const receipt=await upload(raw,'synthetic',fake);assert.equal(receipt.id,'test');assert.match(receipt.name,/^PassSphere-.*\.passsphere$/);assert.equal(called,2);
  await assert.rejects(upload(raw,'synthetic',async()=>({ok:false})));
});
test('origin matching refuses lookalikes, cleartext, non-web and embedded credentials',()=>{
  assert.equal(matchingOrigin('https://example.invalid/login','https://example.invalid/account'),'https://example.invalid');
  for(const value of ['https://example.invalid.attacker.invalid','https://sub.example.invalid','https://example.invalid:8443','http://example.invalid','file:///etc/passwd','https://example.invalid@attacker.invalid'])assert.equal(matchingOrigin('https://example.invalid',value),null);
  assert.equal(safeOrigin('https://user:pass@example.invalid'),null);
});
test('Drive history, bounded encrypted download, and revocation use fixed endpoints',async()=>{
 const {list,download,revoke}=createRequire(import.meta.url)('../desktop/drive.cjs');
 const salt=newSalt(),key=await derive('synthetic-cloud-passphrase',salt),raw=await seal([],key,salt);
 const files=await list('synthetic',async(url,options)=>{
   assert.equal(new URL(url).origin,'https://www.googleapis.com');assert.equal(options.redirect,'error');
   return new Response(JSON.stringify({files:[{id:'safe-1',name:'PassSphere-1.passsphere',size:String(raw.length),modifiedTime:'2026-12-31'},{id:'../wrong',name:'PassSphere-2.passsphere',size:'200'}]}));
 });
 assert.equal(files.length,1);
 assert.equal(await download('synthetic','safe-1',async(url)=>{assert.equal(new URL(url).pathname,'/drive/v3/files/safe-1');return new Response(raw);}),raw);
 await assert.rejects(download('synthetic','../wrong',async()=>{throw Error('Unexpected request');}));
 await assert.rejects(download('synthetic','safe-1',async()=>new Response('{"password":"plaintext"}')));
 assert(await revoke('synthetic',async(url)=>{assert.equal(new URL(url).origin,'https://oauth2.googleapis.com');return new Response('');}));
});

test('Drive upload rejects oversized and malformed acknowledgements',async()=>{
 const salt=newSalt(),key=await derive('synthetic-test-passphrase',salt),raw=await seal([],key,salt);
 for(const response of ['x'.repeat(65537),JSON.stringify({id:'invalid/id'})]){
   let calls=0;await assert.rejects(upload(raw,'synthetic',async()=>new Response(++calls===1?JSON.stringify({files:[{id:'folder-1'}]}):response)));assert.equal(calls,2);
 }
});

test('Drive folder creation uses only application-owned metadata',async()=>{
 const {backupFolder}=createRequire(import.meta.url)('../desktop/drive.cjs');let count=0;
 assert.equal(await backupFolder('synthetic',async(url,options)=>{
   assert.equal(new URL(url).origin,'https://www.googleapis.com');count++;
   if(count===1){assert(new URL(url).searchParams.get('q').includes("value='backups-v1'"));assert.equal(new URL(url).searchParams.get('orderBy'),'createdTime');return new Response(JSON.stringify({files:[]}));}
   assert.equal(options.method,'POST');assert.deepEqual(JSON.parse(options.body),{name:'PassSphere Backups',mimeType:'application/vnd.google-apps.folder',appProperties:{passsphere:'backups-v1'}});return new Response(JSON.stringify({id:'folder-2'}));
 }), 'folder-2');
 assert.equal(count,2);
 await assert.rejects(backupFolder('synthetic',async()=>new Response(JSON.stringify({files:[{id:'../invalid'}]}))));
});

test('registered desktop client configuration loads only valid installed credentials',async()=>{
 const {mkdtemp,writeFile,rm}=await import('node:fs/promises');
 const {tmpdir}=await import('node:os');
 const {join}=await import('node:path');
 const {loadClient}=createRequire(import.meta.url)('../desktop/oauth-client.cjs');
 const dir=await mkdtemp(join(tmpdir(),'passsphere-oauth-')),file=join(dir,'client.json');
 try{
   assert.equal(loadClient(file),null);
   await writeFile(file,JSON.stringify({web:c}));assert.equal(loadClient(file),null);
   await writeFile(file,JSON.stringify({installed:c}));assert.deepEqual(loadClient(file),c);
 }finally{await rm(dir,{recursive:true,force:true});}
});

test('Drive upload rejects a receipt with mismatched parent, name or size',async()=>{
 const salt=newSalt(),key=await derive('synthetic-receipt-passphrase',salt),raw=await seal([],key,salt);
 for(const patch of [{parents:['other']},{name:'other.passsphere'},{size:'1'}]){
   let calls=0;await assert.rejects(upload(raw,'synthetic',async(url,options)=>{
     if(++calls===1)return new Response(JSON.stringify({files:[{id:'folder-1'}]}));
     const meta=JSON.parse(options.body.match(/\r\n\r\n(\{[^\r\n]+\})\r\n--/)[1]);
     return new Response(JSON.stringify({id:'test',name:meta.name,parents:['folder-1'],size:String(Buffer.byteLength(raw)),...patch}));
   }),/metadata/);assert.equal(calls,2);
 }
});

test('Drive errors expose only bounded fixed diagnostics, not Google response text',async()=>{
 const {backupFolder,DriveRequestError}=createRequire(import.meta.url)('../desktop/drive.cjs');
 for(const [status,reason,expected] of [[403,'SERVICE_DISABLED','API is disabled'],[400,'invalid','Google rejected'],[401,'authError','Authorization expired']]){
  await assert.rejects(backupFolder('synthetic',async()=>new Response(JSON.stringify({error:{message:'PRIVATE-RESPONSE',details:[{reason}]}}),{status})),
    e=>e instanceof DriveRequestError&&e.message.includes(expected)&&!e.message.includes('PRIVATE-RESPONSE'));
 }
});
