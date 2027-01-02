import test from 'node:test';
import assert from 'node:assert/strict';
import {summarize} from '../scripts/site-metrics.mjs';
const a=(id,name,download_count)=>({id,name,download_count});
test('site metrics aggregate release packages, not users, sources, checksums or duplicates',()=>{
 const releases=[[{draft:false,assets:[a(1,'PassSphere-Setup-0.5.0.exe',7),a(2,'PassSphere-0.5.0-Android.apk',5),a(3,'PassSphere-0.5.0-chromium.zip',3),a(4,'SHA256SUMS.txt',6),a(5,'PassSphere-source.zip',9)]}],[{draft:false,assets:[a(1,'PassSphere-Setup-0.5.0.exe',7),a(6,'PassSphere-0.5.0-Linux.AppImage',2)]},{draft:true,assets:[a(7,'PassSphere-next.apk',500)]}]];
 assert.deepEqual(summarize(releases,'fixed'),{updated:'fixed',total:17,desktop:9,android:5,extensions:3,activeUsers:null});
 assert.throws(()=>summarize([[{draft:false,assets:[a(1,'PassSphere-Setup.exe',-1)]}]]));
});
