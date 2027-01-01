export function safeOrigin(value){
  try{
    const url=new URL(value);
    return url.protocol==='https:'&&!url.username&&!url.password&&url.origin!=='null'?url.origin:null;
  }catch{return null;}
}
export function matchingOrigin(saved,active){
  const origin=safeOrigin(saved);
  return origin&&origin===safeOrigin(active)?origin:null;
}
export async function fillActive(item,stillUnlocked=()=>true){
  const api=globalThis.browser||globalThis.chrome;
  if(!api?.tabs?.query||!api?.scripting?.executeScript)return 'unavailable';
  const [tab]=await api.tabs.query({active:true,currentWindow:true});
  const origin=matchingOrigin(item.url,tab?.url);
  if(!origin||!Number.isInteger(tab.id))return 'origin';
  if(!stillUnlocked())return 'locked';
  const result=await api.scripting.executeScript({
    target:{tabId:tab.id,allFrames:false},
    func:(expected,username,password)=>{
      if(window.top!==window||document.visibilityState!=='visible'||location.origin!==expected||location.protocol!=='https:')return false;
      const visible=e=>!e.disabled&&!e.readOnly&&e.getClientRects().length>0&&getComputedStyle(e).visibility==='visible'&&getComputedStyle(e).display!=='none';
      const candidates=[...document.querySelectorAll('input[type=password]')].filter(e=>visible(e)&&e.autocomplete!=='new-password');
      if(candidates.length!==1)return false;
      const field=candidates[0],form=field.form;
      if(!form)return false;
      try{if(new URL(form.action,location.href).origin!==expected||form.method.toLowerCase()!=='post')return false;}catch{return false;}
      for(const el of form.elements){
        if((el instanceof HTMLButtonElement&&el.type==='submit')||(el instanceof HTMLInputElement&&['submit','image'].includes(el.type))){
          try{if((el.hasAttribute('formaction')&&new URL(el.formAction,location.href).origin!==expected)||(el.hasAttribute('formmethod')&&el.formMethod.toLowerCase()!=='post'))return false;}catch{return false;}
        }
      }
      const users=[...form.elements].filter(e=>e instanceof HTMLInputElement&&e!==field&&['text','email','tel'].includes(e.type)&&visible(e)&&(e.autocomplete==='username'||e.type==='email'));
      if(users.length!==1)return false;
      const setter=Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value')?.set;
      if(!setter)return false;
      setter.call(users[0],username);
      setter.call(field,password);
      for(const el of [users[0],field])el.dispatchEvent(new Event('input',{bubbles:true}));
      return true;
    },
    args:[origin,item.username,item.password]
  });
  return result?.length===1&&result[0].result===true?'filled':'form';
}
