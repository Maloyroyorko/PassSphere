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
    assert(options.body.includes(raw));assert(!options.body.includes('synthetic-test-passphrase'));
    assert.equal(options.headers.Authorization,'Bearer synthetic');return {ok:true,json:async()=>({id:'test'})};
  };
  await assert.rejects(upload('{"password":"test"}','synthetic',fake));
  assert.equal(called,0);
  assert.equal(await upload(raw,'synthetic',fake),true);assert.equal(called,1);
  await assert.rejects(upload(raw,'synthetic',async()=>({ok:false})));
});
test('origin matching refuses lookalikes, cleartext, non-web and embedded credentials',()=>{
  assert.equal(matchingOrigin('https://example.invalid/login','https://example.invalid/account'),'https://example.invalid');
  for(const value of ['https://example.invalid.attacker.invalid','https://sub.example.invalid','https://example.invalid:8443','http://example.invalid','file:///etc/passwd','https://example.invalid@attacker.invalid'])assert.equal(matchingOrigin('https://example.invalid',value),null);
  assert.equal(safeOrigin('https://user:pass@example.invalid'),null);
});
