import {test} from 'node:test';
import assert from 'node:assert/strict';
import {filterEntries,categories,health} from '../vault/search.mjs';
import {derive,newSalt,seal,openVault} from '../vault/crypto.mjs';
const base={username:'demo@example.invalid',password:'synthetic-secret',notes:'',category:'Social',url:'https://facebook.example.invalid'};
const items=[{...base,id:crypto.randomUUID(),title:'Facebook',favorite:true,accessed:10},{...base,id:crypto.randomUUID(),title:'GitHub',url:'https://github.example.invalid',category:'Work',favorite:false,accessed:40},{...base,id:crypto.randomUUID(),title:'Other',username:'other@example.invalid',url:'https://instagram.example.invalid',favorite:false,accessed:1}];
test('search matches site names, domain, username, category, multiword',()=>{
 assert.deepEqual(filterEntries(items,{query:'FACEbook'}).map(i=>i.title),['Facebook']);
 assert.deepEqual(filterEntries(items,{query:'github.example.invalid'}).map(i=>i.title),['GitHub']);
 assert.deepEqual(filterEntries(items,{query:'other@example.invalid'}).map(i=>i.title),['Other']);
 assert.deepEqual(filterEntries(items,{query:'social facebook'}).map(i=>i.title),['Facebook']);
 assert.deepEqual(filterEntries(items,{query:'synthetic-secret'}),[]);
});
test('favorite, category, sorting and password-health counts',()=>{
 assert.deepEqual(filterEntries(items,{favorites:true}).map(i=>i.title),['Facebook']);
 assert.deepEqual(filterEntries(items,{category:'Work'}).map(i=>i.title),['GitHub']);
 assert.deepEqual(filterEntries(items,{sort:'recent'}).map(i=>i.title),['GitHub','Facebook','Other']);
 assert.deepEqual(categories(items),['Social','Work']);
 assert.equal(health(items).reused,3);
});
test('encrypted favorite and recent metadata survives restoration',async()=>{
 const salt=newSalt(),key=await derive('synthetic-master-passphrase',salt);
 const raw=await seal(items,key,salt);
 assert(!raw.includes('Facebook'));assert(!raw.includes('favorite'));
 assert.deepEqual((await openVault(raw,'synthetic-master-passphrase')).items,items);
});
