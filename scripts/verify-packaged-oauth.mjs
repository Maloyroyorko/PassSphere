import {createRequire} from 'node:module';
import {readdir,readFile} from 'node:fs/promises';
import {join} from 'node:path';
const require=createRequire(import.meta.url);
const {extractFile}=require('@electron/asar');
const expected=await readFile('desktop/oauth-client.json');
const archives=[];
async function walk(dir){
  for(const item of await readdir(dir,{withFileTypes:true})){
    const path=join(dir,item.name);
    if(item.isDirectory())await walk(path);
    else if(item.isFile()&&item.name==='app.asar')archives.push(path);
  }
}
await walk('dist');
if(!archives.length)throw Error('Packaged application archive not found');
for(const archive of archives){
  let actual;
  try{actual=extractFile(archive,'desktop/oauth-client.json');}
  catch{throw Error('Registered client missing from packaged application');}
  if(!Buffer.isBuffer(actual)||!actual.equals(expected))throw Error('Registered client differs in packaged application');
}
console.log('Registered desktop OAuth configuration verified inside packaged application.');
