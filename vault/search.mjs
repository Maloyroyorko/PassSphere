const norm=value=>String(value||'').normalize('NFKC').toLocaleLowerCase();
export function filterEntries(items,{query='',category='',favorites=false,sort='alpha'}={}){
  const terms=norm(query).trim().split(/\s+/).filter(Boolean);
  const results=items.filter(item=>{
    if(favorites&&!item.favorite)return false;
    if(category&&item.category!==category)return false;
    const searchable=norm([item.title,item.url,item.username,item.category].join(' '));
    return terms.every(term=>searchable.includes(term));
  });
  const alpha=(a,b)=>a.title.localeCompare(b.title,undefined,{sensitivity:'base'})||a.id.localeCompare(b.id);
  return results.sort(sort==='recent'?(a,b)=>(b.accessed||0)-(a.accessed||0)||alpha(a,b):sort==='az-desc'?(a,b)=>alpha(b,a):alpha);
}
export function categories(items){return [...new Set(items.map(i=>i.category).filter(Boolean))].sort((a,b)=>a.localeCompare(b));}
export function health(items){
  const seen=new Map();
  for(const item of items)if(item.password)seen.set(item.password,(seen.get(item.password)||0)+1);
  return {weak:items.filter(i=>i.password&&(i.password.length<12||/^(.)\1+$/.test(i.password)||/^(password|123456|qwerty|letmein|admin)[0-9!]*$/i.test(i.password))).length,reused:items.filter(i=>i.password&&seen.get(i.password)>1).length};
}
