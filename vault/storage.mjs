// Serialize compare-and-write across cooperating renderer contexts.
// Native desktop and Android single-instance clients use the synchronous path.
export async function commitCiphertext({storage,key,raw,expected,valid,locks,singleInstance=false}){
  const commit=()=>{
    if(!valid())throw Error('Vault operation cancelled');
    if(storage.getItem(key)!==expected)throw Error('Vault changed in another window');
    storage.setItem(key,raw);
  };
  if(singleInstance){commit();return;}
  if(!locks?.request)throw Error('Safe cross-window storage locking is unavailable');
  await locks.request('passsphere.vault.write',{mode:'exclusive'},commit);
}
