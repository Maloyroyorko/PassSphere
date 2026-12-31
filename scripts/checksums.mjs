import {readdir,readFile,writeFile} from 'node:fs/promises';
import {createHash} from 'node:crypto';
import path from 'node:path';
const folder=process.argv[2]||'dist';
const names=(await readdir(folder)).filter(n=>/\.(exe|dmg|AppImage|apk|zip)$/.test(n)).sort();
if(!names.length)throw Error('No build artifacts');
const lines=[];
for(const name of names){const digest=createHash('sha256').update(await readFile(path.join(folder,name))).digest('hex');lines.push(digest+'  '+name);}
await writeFile(path.join(folder,'SHA256SUMS.txt'),lines.join('\n')+'\n');
