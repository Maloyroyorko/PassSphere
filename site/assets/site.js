'use strict';
const menu=document.querySelector('.menu'),nav=document.querySelector('#nav');
if(menu&&nav){
  document.documentElement.classList.add('js-menu');
  menu.addEventListener('click',()=>{const open=menu.getAttribute('aria-expanded')!=='true';menu.setAttribute('aria-expanded',String(open));nav.classList.toggle('open',open);});
  document.addEventListener('keydown',event=>{if(event.key==='Escape'&&nav.classList.contains('open')){menu.setAttribute('aria-expanded','false');nav.classList.remove('open');menu.focus();}});
}
if('IntersectionObserver' in window&&!matchMedia('(prefers-reduced-motion: reduce)').matches){
  const observer=new IntersectionObserver(entries=>{for(const item of entries){if(item.isIntersecting){item.target.classList.add('visible');observer.unobserve(item.target);}}},{threshold:.08});
  document.documentElement.classList.add('js-motion');document.querySelectorAll('.reveal').forEach(el=>observer.observe(el));
}
const slider=document.querySelector('#threshold');
if(slider){
  const output=document.querySelector('#threshold-value'),bars=document.querySelector('#delay-bars'),times=['1m','2m','4m','8m','15m'],widths=[9,17,29,55,100];
  slider.addEventListener('input',()=>{
    const limit=Math.min(10,Math.max(3,Number(slider.value)||5));output.value=String(limit);
    const rows=[['1–'+(limit-1),'2s',3],...times.map((t,i)=>[String(limit+i)+(i===4?'+':''),t,widths[i]])];
    bars.replaceChildren(...rows.map(([attempt,delay,width])=>{const row=document.createElement('div'),label=document.createElement('span'),bar=document.createElement('span'),value=document.createElement('b');label.textContent=attempt;bar.className='bar';bar.style.setProperty('--bar',width+'%');value.textContent=delay;row.append(label,bar,value);return row;}));
  });
}
const metrics=document.querySelectorAll('[data-metric]');
if(metrics.length){
  const script=document.querySelector('script[src$="assets/site.js"]');
  const status=document.querySelectorAll('[data-metric-status]');
  const endpoint=new URL('../metrics.json',script.src);
  fetch(endpoint,{credentials:'omit',cache:'no-cache'}).then(response=>{if(!response.ok)throw Error('Metrics unavailable');return response.json();}).then(data=>{
    if(!data.updated||!Number.isFinite(Date.parse(data.updated)))throw Error('Metrics unavailable');
    for(const el of metrics){const value=data[el.dataset.metric];if(!Number.isSafeInteger(value)||value<0)throw Error('Metrics invalid');}
    for(const el of metrics)el.textContent=new Intl.NumberFormat('en').format(data[el.dataset.metric]);
    status.forEach(el=>{el.textContent='GitHub release statistics · updated '+new Date(data.updated).toLocaleDateString('en',{month:'short',day:'numeric',year:'numeric',timeZone:'UTC'})+' UTC.';});
  }).catch(()=>{status.forEach(el=>{el.textContent='Download statistics are temporarily unavailable.';});});
}
