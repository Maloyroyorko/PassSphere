import {mkdir,cp,writeFile,appendFile} from 'node:fs/promises';
const base={manifest_version:3,name:'PassSphere',version:'0.4.4',description:'Local-first encrypted password vault. Explicit origin-checked autofill.',action:{default_title:'PassSphere',default_popup:'vault/index.html'},content_security_policy:{extension_pages:"default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'"}};
for(const name of ['chromium','firefox']){
  const target='dist/'+name;
  await mkdir(target,{recursive:true});await cp('vault',target+'/vault',{recursive:true});
  await appendFile(target+'/vault/style.css','\nbody{width:380px;max-width:100%;min-width:320px}\n');
  const manifest=structuredClone(base);
  manifest.permissions=['clipboardWrite','activeTab','scripting'];
  if(name==='firefox')manifest.browser_specific_settings={gecko:{id:'passsphere@websecurityinsights.my.id',strict_min_version:'128.0',data_collection_permissions:{required:['none']}}};
  await writeFile(target+'/manifest.json',JSON.stringify(manifest,null,2)+'\n');
}
