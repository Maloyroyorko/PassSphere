import {test} from 'node:test';
import assert from 'node:assert/strict';
import {newSalt,derive,seal,openVault,parseEnvelope,generate,MAX_FILE,validateItems} from '../vault/crypto.mjs';
const password='synthetic-master-passphrase-for-tests';
const items=[{id:crypto.randomUUID(),title:'Example',username:'demo@example.invalid',password:'synthetic-secret',url:'https://example.invalid',notes:'<img src=x onerror=alert(1)>',category:'Test'}];
const salt=newSalt();
const key=await derive(password,salt);
const raw=await seal(items,key,salt);
test('encrypted round trip, no plaintext and non-extractable key',async()=>{
  assert(!raw.includes('synthetic-secret'));assert(!raw.includes('demo@example.invalid'));assert.equal(key.extractable,false);
  assert.deepEqual((await openVault(raw,password)).items,items);
});
test('wrong passphrase and ciphertext tampering rejected',async()=>{
  await assert.rejects(openVault(raw,'incorrect'));
  const o=JSON.parse(raw);o.data=(o.data[0]==='A'?'B':'A')+o.data.slice(1);
  await assert.rejects(openVault(JSON.stringify(o),password));
});
test('fresh nonces and independent salts',async()=>{
  assert.notEqual(parseEnvelope(raw).iv,parseEnvelope(await seal(items,key,salt)).iv);
  assert.notEqual(newSalt(),newSalt());
});
test('unsupported parameters and oversized input rejected',()=>{
  const o=JSON.parse(raw);o.iterations=1;
  assert.throws(()=>parseEnvelope(JSON.stringify(o)));
  assert.throws(()=>parseEnvelope('x'.repeat(MAX_FILE+1)));
  assert.throws(()=>validateItems([...items,...items]));
});
test('generator produces bounded random passwords',()=>{
  const a=generate(48),b=generate(48);assert.equal(a.length,48);assert.notEqual(a,b);assert.throws(()=>generate(2));
});
test('device-derived key is compatible with existing vault and non-extractable after import',async()=>{
  const {deriveRawForDevice,encodeDeviceKey,importDeviceKey,openWithKey}=await import('../vault/crypto.mjs');
  const bytes=await deriveRawForDevice(password,salt);
  try{
    const imported=await importDeviceKey(encodeDeviceKey(bytes));
    assert.equal(imported.extractable,false);
    assert.deepEqual((await openWithKey(raw,imported)).items,items);
    const newKey=await derive('a different synthetic passphrase',newSalt());
    await assert.rejects(openWithKey(raw,newKey));
  }finally{bytes.fill(0);}
});
test('passphrase rotation preserves data while rejecting the former passphrase',async()=>{
  const nextSalt=newSalt(),nextPass='a rotated synthetic passphrase',nextKey=await derive(nextPass,nextSalt);
  const next=await seal((await openVault(raw,password)).items,nextKey,nextSalt);
  await assert.rejects(openVault(next,password));
  assert.deepEqual((await openVault(next,nextPass)).items,items);
});
test('v2 scrypt agrees with Node native scrypt, authenticates envelope and rejects tampering',async()=>{
  const {scryptSync}=await import('node:crypto');
  const {deriveRawForDevice,encodeDeviceKey,importDeviceKey}=await import('../vault/crypto.mjs');
  const salt2=newSalt(), bytes=await deriveRawForDevice(password,salt2,2);
  try{
    const native=scryptSync(password,Buffer.from(salt2,'base64'),32,{N:65536,r:8,p:2,maxmem:80*1024*1024});
    assert.deepEqual(Buffer.from(bytes),native);native.fill(0);
    const k=await importDeviceKey(encodeDeviceKey(bytes));
    const v2=await seal(items,k,salt2,2);
    assert.equal(parseEnvelope(v2).version,2);
    assert(!v2.includes('synthetic-secret'));assert.equal(k.extractable,false);
    assert.deepEqual((await openVault(v2,password)).items,items);
    await assert.rejects(openVault(v2,'wrong synthetic phrase'));
    const changed={...JSON.parse(v2),N:131072};
    assert.throws(()=>parseEnvelope(JSON.stringify(changed)));
    const o=JSON.parse(v2);o.data=(o.data[0]==='A'?'B':'A')+o.data.slice(1);
    await assert.rejects(openVault(JSON.stringify(o),password));
  }finally{bytes.fill(0);}
});

test('concurrent key derivation is rejected and guard releases after completion',async()=>{
 const a=derive(password,newSalt(),2);
 await assert.rejects(derive(password,newSalt(),2),/already running/);
 await a;
 const key=await derive(password,newSalt(),1);assert.equal(key.extractable,false);
});


test('all record fields including source-code notes are ciphertext; salt is authenticated public metadata',async()=>{
  const marker='const privateSourceCode = "synthetic-only";';
  const record={...items[0],title:'Synthetic private title',notes:marker};
  const encrypted=await seal([record],key,salt);
  const envelope=parseEnvelope(encrypted);
  for(const field of ['title','username','password','url','notes','category'])assert(!encrypted.includes(record[field]));
  assert.equal(envelope.salt,salt);
  assert.deepEqual((await openVault(encrypted,password)).items,[record]);
  const altered={...envelope,salt:newSalt()};
  await assert.rejects(openVault(JSON.stringify(altered),password));
});
