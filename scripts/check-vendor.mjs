import {readFile} from 'node:fs/promises';
import assert from 'node:assert/strict';
for(const name of ['scrypt.js','hmac.js','sha2.js','utils.js','_md.js','_u64.js','LICENSE']){
  assert.deepEqual(await readFile('vault/vendor/'+name),await readFile('node_modules/@noble/hashes/'+name),name+' differs from pinned package');
}
