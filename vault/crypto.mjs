import {scryptAsync} from './vendor/scrypt.js';
const enc = new TextEncoder();
const dec = new TextDecoder('utf-8', {fatal:true});
export const MAX_FILE = 2_000_000;
export const ITERATIONS = 600_000;
export const CURRENT_VERSION = 2;
const SCRYPT = {N:65536,r:8,p:2};
let deriving=false;
const random = n => crypto.getRandomValues(new Uint8Array(n));
const b64 = bytes => Array.from({length:Math.ceil(bytes.length/8192)},(_,i)=>String.fromCharCode(...bytes.subarray(i*8192,(i+1)*8192))).join('');
const encode = bytes => btoa(b64(bytes));
function decode(s, length) {
  if(typeof s !== 'string' || s.length > MAX_FILE || !/^[A-Za-z0-9+/]*={0,2}$/.test(s)) throw Error('Invalid encoding');
  const a=Uint8Array.from(atob(s), c=>c.charCodeAt(0));
  if(encode(a)!==s || (length!==undefined && a.length!==length)) throw Error('Invalid encoding');
  return a;
}
export function parseEnvelope(raw) {
  if(typeof raw!=='string' || raw.length>MAX_FILE) throw Error('Invalid vault size');
  const o=JSON.parse(raw);
  if(!o || o.format!=='PassSphere' || o.cipher!=='AES-256-GCM')throw Error('Unsupported vault format');
  const h=header(o.salt,o.version);
  const required=[...Object.keys(h),'iv','data'].sort().join(',');
  if(Object.keys(o).sort().join(',')!==required||Object.entries(h).some(([k,v])=>o[k]!==v))throw Error('Unsupported vault format');
  decode(o.salt,16); decode(o.iv,12);
  if(decode(o.data).length<16) throw Error('Invalid ciphertext');
  return {...h,iv:o.iv,data:o.data};
}
function header(salt,version){
  if(version===1)return {format:'PassSphere',version:1,kdf:'PBKDF2-SHA256',iterations:ITERATIONS,cipher:'AES-256-GCM',salt};
  if(version===2)return {format:'PassSphere',version:2,kdf:'scrypt',N:SCRYPT.N,r:SCRYPT.r,p:SCRYPT.p,cipher:'AES-256-GCM',salt};
  throw Error('Unsupported vault version');
}
const aad=o=>enc.encode(JSON.stringify(header(o.salt,o.version)));
export async function derive(password,salt,version=CURRENT_VERSION){
  const bytes=await deriveRawForDevice(password,salt,version);
  try{return await crypto.subtle.importKey('raw',bytes,{name:'AES-GCM'},false,['encrypt','decrypt']);}
  finally{bytes.fill(0);}
}
export async function deriveRawForDevice(password,salt,version=CURRENT_VERSION){
  if(typeof password!=='string'||password.length<1||password.length>1024)throw Error('Invalid password length');
  const saltBytes=decode(salt,16);
  if(deriving)throw Error('Key derivation already running');
  const bytes=enc.encode(password);deriving=true;
  try{
    if(version===2)return await scryptAsync(bytes,saltBytes,{...SCRYPT,dkLen:32,maxmem:80*1024*1024,asyncTick:10});
    if(version!==1)throw Error('Unsupported vault version');
    const base=await crypto.subtle.importKey('raw',bytes,'PBKDF2',false,['deriveBits']);
    return new Uint8Array(await crypto.subtle.deriveBits({name:'PBKDF2',salt:saltBytes,iterations:ITERATIONS,hash:'SHA-256'},base,256));
  }finally{bytes.fill(0);deriving=false;}
}
export function encodeDeviceKey(bytes){if(bytes.length!==32)throw Error('Invalid key');return encode(bytes);}
export async function importDeviceKey(encoded){
  const bytes=decode(encoded,32);
  try{return await crypto.subtle.importKey('raw',bytes,{name:'AES-GCM'},false,['encrypt','decrypt']);}
  finally{bytes.fill(0);}
}
export function newSalt(){return encode(random(16));}
export function validateItems(items) {
  if(!Array.isArray(items)||items.length>1500) throw Error('Invalid entry count');
  const ids=new Set();
  for(const item of items){
    if(!item||typeof item!=='object'||typeof item.id!=='string'||!/^[0-9a-f-]{36}$/.test(item.id)||ids.has(item.id)) throw Error('Invalid entry ID');
    ids.add(item.id);
    for(const [k,max] of Object.entries({title:200,username:500,password:4096,url:2048,notes:10000,category:100})){
      if(typeof item[k]!=='string'||item[k].length>max) throw Error('Invalid entry field');
    }
    if(!item.title.trim()) throw Error('Missing entry title');
    if(item.favorite!==undefined&&typeof item.favorite!=='boolean')throw Error('Invalid favorite');
    if(item.accessed!==undefined&&(!Number.isSafeInteger(item.accessed)||item.accessed<0))throw Error('Invalid recent timestamp');
  }
  return items.map(({id,title,username,password,url,notes,category,favorite,accessed})=>({id,title,username,password,url,notes,category,...(favorite!==undefined?{favorite}:{}),...(accessed!==undefined?{accessed}:{})}));
}
export async function seal(items,key,salt,version=CURRENT_VERSION) {
  const iv=random(12);
  const plaintext=enc.encode(JSON.stringify(validateItems(items)));
  if(plaintext.length>1_400_000){plaintext.fill(0);throw Error('Vault is full');}
  try{
    const o={...header(salt,version),iv:encode(iv)};
    o.data=encode(new Uint8Array(await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:aad(o),tagLength:128},key,plaintext)));
    const raw=JSON.stringify(o); if(raw.length>MAX_FILE) throw Error('Vault is full');
    return raw;
  }finally{plaintext.fill(0);}
}
export async function openVault(raw,password){
  const o=parseEnvelope(raw);
  const key=await derive(password,o.salt,o.version);
  return openWithKey(raw,key);
}
export async function openWithKey(raw,key){
  const o=parseEnvelope(raw);
  const plain=new Uint8Array(await crypto.subtle.decrypt({name:'AES-GCM',iv:decode(o.iv,12),additionalData:aad(o),tagLength:128},key,decode(o.data)));
  try {return {key,salt:o.salt,version:o.version,items:validateItems(JSON.parse(dec.decode(plain)))};} finally {plain.fill(0);}
}
export function generate(length=24) {
  if(!Number.isInteger(length)||length<16||length>128) throw Error('Length must be 16–128');
  const alphabet='ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%^&*_-+=';
  const limit=256-(256%alphabet.length);
  let result='';
  while(result.length<length){for(const n of random(128)){if(n<limit)result+=alphabet[n%alphabet.length];if(result.length===length)break;}}
  return result;
}
