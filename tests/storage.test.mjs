import {test} from 'node:test';
import assert from 'node:assert/strict';
import {commitCiphertext} from '../vault/storage.mjs';
const store=()=>{let value=null;return {getItem:()=>value,setItem:(_,raw)=>{value=raw;}}};
const serial=()=>{let tail=Promise.resolve();return {request(name,options,fn){assert.equal(name,'passsphere.vault.write');assert.equal(options.mode,'exclusive');const result=tail.then(fn);tail=result.catch(()=>{});return result;}}};
test('serialized compare-and-write prevents lost updates between cooperating contexts',async()=>{
 const storage=store(),locks=serial(),opts={storage,key:'vault',expected:null,valid:()=>true,locks};
 const results=await Promise.allSettled([commitCiphertext({...opts,raw:'ciphertext-a'}),commitCiphertext({...opts,raw:'ciphertext-b'})]);
 assert.equal(results[0].status,'fulfilled');assert.equal(results[1].status,'rejected');assert.equal(storage.getItem('vault'),'ciphertext-a');
});
test('cancelled operation and unavailable lock manager fail closed',async()=>{
 const storage=store(),locks=serial();
 await assert.rejects(commitCiphertext({storage,key:'vault',raw:'ciphertext',expected:null,valid:()=>false,locks}),/cancelled/);
 await assert.rejects(commitCiphertext({storage,key:'vault',raw:'ciphertext',expected:null,valid:()=>true}),/locking is unavailable/);
 assert.equal(storage.getItem('vault'),null);
});
test('single-instance native write keeps compare-and-write and cancellation checks',async()=>{
 const storage=store(),opts={storage,key:'vault',expected:null,valid:()=>true,singleInstance:true};
 await commitCiphertext({...opts,raw:'ciphertext'});
 await assert.rejects(commitCiphertext({...opts,raw:'stale'}),/changed/);
 assert.equal(storage.getItem('vault'),'ciphertext');
});
