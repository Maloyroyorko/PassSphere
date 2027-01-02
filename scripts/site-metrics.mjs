import {readFile,writeFile} from 'node:fs/promises';
import {pathToFileURL} from 'node:url';
export function summarize(pages,updated=new Date().toISOString()){
  if(!Array.isArray(pages)||!pages.every(Array.isArray))throw Error('Unexpected GitHub releases response');
  const result={updated,total:0,desktop:0,android:0,extensions:0,activeUsers:null};
  const seen=new Set();
  for(const page of pages)for(const release of page){
    if(!release||release.draft!==false||!Array.isArray(release.assets))continue;
    for(const asset of release.assets){
      if(!asset||!['number','string'].includes(typeof asset.id)||seen.has(asset.id)||typeof asset.name!=='string'||!/^passsphere[-_]/i.test(asset.name))continue;
      const group=/\.apk$/i.test(asset.name)?'android':/\.(exe|dmg|appimage)$/i.test(asset.name)?'desktop':/(chromium|firefox|safari|extension).*\.zip$/i.test(asset.name)?'extensions':null;
      if(!group)continue;
      if(!Number.isSafeInteger(asset.download_count)||asset.download_count<0)throw Error('Invalid download counter');
      seen.add(asset.id);result[group]+=asset.download_count;result.total+=asset.download_count;
      if(!Number.isSafeInteger(result.total))throw Error('Download counter overflow');
    }
  }
  return result;
}
if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href){
  const input=process.argv[2],output=process.argv[3];
  if(!input||!output)throw Error('Usage: node scripts/site-metrics.mjs input.json output.json');
  const result=summarize(JSON.parse(await readFile(input,'utf8')));
  await writeFile(output,JSON.stringify(result,null,2)+'\n');
  console.log('Updated aggregate release download counts.');
}
