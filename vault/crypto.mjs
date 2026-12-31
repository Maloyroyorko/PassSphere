const enc = new TextEncoder();
const dec = new TextDecoder('utf-8', {fatal:true});
export const MAX_FILE = 2_000_000;
export const ITERATIONS = 600_000;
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
  if(!o || Object.keys(o).sort().join(',')!=='cipher,data,format,iterations,iv,kdf,salt,version' || o.format!=='PassSphere' || o.version!==1 || o.kdf!=='PBKDF2-SHA256' || o.iterations!==ITERATIONS || o.cipher!=='AES-256-GCM') throw Error('Unsupported vault format');
  decode(o.salt,16); decode(o.iv,12);
  if(decode(o.data).length<16) throw Error('Invalid ciphertext');
  return {format:o.format,version:o.version,kdf:o.kdf,iterations:o.iterations,cipher:o.cipher,salt:o.salt,iv:o.iv,data:o.data};
}
const header=(salt)=>({format:'PassSphere',version:1,kdf:'PBKDF2-SHA256',iterations:ITERATIONS,cipher:'AES-256-GCM',salt});
const aad=o=>enc.encode(JSON.stringify(header(o.salt)));
export async function derive(password,salt) {
  if(typeof password!=='string' || password.length<1 || password.length>1024) throw Error('Invalid password length');
  const bytes=enc.encode(password);
  try {
    const base=await crypto.subtle.importKey('raw',bytes,'PBKDF2',false,['deriveKey']);
    return await crypto.subtle.deriveKey({name:'PBKDF2',salt:decode(salt,16),iterations:ITERATIONS,hash:'SHA-256'},base,{name:'AES-GCM',length:256},false,['encrypt','decrypt']);
  } finally { bytes.fill(0); }
}
export async function deriveRawForDevice(password,salt){
  if(typeof password!=='string'||password.length<1||password.length>1024)throw Error('Invalid password length');
  const bytes=enc.encode(password);
  try{
    const base=await crypto.subtle.importKey('raw',bytes,'PBKDF2',false,['deriveBits']);
    return new Uint8Array(await crypto.subtle.deriveBits({name:'PBKDF2',salt:decode(salt,16),iterations:ITERATIONS,hash:'SHA-256'},base,256));
  }finally{bytes.fill(0);}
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
export async function seal(items,key,salt) {
  const iv=random(12);
  const plaintext=enc.encode(JSON.stringify(validateItems(items)));
  if(plaintext.length>1_400_000){plaintext.fill(0);throw Error('Vault is full');}
  try{
    const o={...header(salt),iv:encode(iv)};
    o.data=encode(new Uint8Array(await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:aad(o),tagLength:128},key,plaintext)));
    const raw=JSON.stringify(o); if(raw.length>MAX_FILE) throw Error('Vault is full');
    return raw;
  }finally{plaintext.fill(0);}
}
export async function openVault(raw,password){
  const o=parseEnvelope(raw);
  const key=await derive(password,o.salt);
  return openWithKey(raw,key);
}
export async function openWithKey(raw,key){
  const o=parseEnvelope(raw);
  const plain=new Uint8Array(await crypto.subtle.decrypt({name:'AES-GCM',iv:decode(o.iv,12),additionalData:aad(o),tagLength:128},key,decode(o.data)));
  try {return {key,salt:o.salt,items:validateItems(JSON.parse(dec.decode(plain)))};} finally {plain.fill(0);}
}
export function generate(length=24) {
  if(!Number.isInteger(length)||length<16||length>128) throw Error('Length must be 16–128');
  const alphabet='ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%^&*_-+=';
  const limit=256-(256%alphabet.length);
  let result='';
  while(result.length<length){for(const n of random(128)){if(n<limit)result+=alphabet[n%alphabet.length];if(result.length===length)break;}}
  return result;
}
