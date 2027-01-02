import {test,expect} from '@playwright/test';
import {createServer} from 'node:http';
import {readFile} from 'node:fs/promises';
import {resolve,extname,sep} from 'node:path';
const root=resolve('site');
let server,base;
test.beforeAll(async()=>{
  server=createServer(async(req,res)=>{
    try{
      const uri=new URL(req.url,'http://localhost'),pathname=decodeURIComponent(uri.pathname);
      const file=resolve(root,'.'+pathname+(pathname.endsWith('/')?'index.html':''));
      if(!file.startsWith(root+sep))throw Error('out of root');
      const types={'.html':'text/html; charset=utf-8','.css':'text/css','.js':'text/javascript','.json':'application/json','.xml':'application/xml','.txt':'text/plain'};
      const data=await readFile(file);
      res.writeHead(200,{'Content-Type':types[extname(file)]||'application/octet-stream','Cache-Control':'no-store'});res.end(data);
    }catch{res.writeHead(404);res.end();}
  });
  await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));base='http://127.0.0.1:'+server.address().port+'/';
});
test.afterAll(async()=>{server.closeAllConnections();await new Promise(resolve=>server.close(resolve));});
test('homepage renders metrics with no user tracking and interactive cooldown preview',async({page})=>{
  await page.setViewportSize({width:1440,height:900});
  await page.route('**/metrics.json',r=>r.fulfill({json:{updated:'2027-01-02T12:00:00Z',total:126,desktop:100,android:20,extensions:6,activeUsers:null}}));
  const errors=[];page.on('pageerror',e=>errors.push(e.message));
  await page.goto(base);
  await expect(page.getByRole('heading',{level:1})).toContainText('Keep secrets');
  await expect(page.locator('[data-metric="total"]')).toHaveText('126');
  await expect(page.getByText('Not tracked',{exact:true})).toBeVisible();
  await expect(page.getByRole('link',{name:'Windows EXE ↓'})).toBeVisible();
  await page.locator('#threshold').fill('3');
  await expect(page.locator('#threshold-value')).toHaveText('3');
  await expect(page.locator('#delay-bars')).toContainText('1–2');
  await expect(page.locator('#delay-bars')).toContainText('15m');
  await expect(page.locator('figure.diagram')).toHaveCount(5);
  await expect(page.locator('body')).not.toContainText('**');
  await expect(page.locator('link[rel=icon]')).toHaveAttribute('href','./assets/favicon.svg');
  expect(errors).toEqual([]);

});
test('mobile navigation and each independent page are responsive and accessible',async({page})=>{
  await page.setViewportSize({width:390,height:844});
  await page.goto(base);
  await page.getByRole('button',{name:'Toggle navigation'}).click();
  await expect(page.locator('#nav')).toBeVisible();
  await page.getByRole('navigation').getByRole('link',{name:'Downloads'}).click();
  await expect(page.getByRole('heading',{level:1})).toContainText('Choose your build');
  for(const path of ['', 'downloads/','security/','privacy/','terms/','docs/','about/']){
    const res=await page.goto(base+path);
    expect(res.status()).toBe(200);
    await expect(page.locator('main h1')).toBeVisible();
    expect(await page.evaluate(()=>document.documentElement.scrollWidth<=window.innerWidth+1)).toBe(true);
    await expect(page.getByRole('link',{name:'Maloy Roy Orko',exact:true}).last()).toHaveAttribute('href','https://maloyroyorko.kesug.com/');
  }

});
test('missing download metrics remain unavailable, never showing false zero',async({page})=>{
 await page.route('**/metrics.json',r=>r.fulfill({status:503,body:'unavailable'}));
 await page.goto(base);
 await expect(page.locator('[data-metric-status]')).toContainText('temporarily unavailable');
 await expect(page.locator('[data-metric="total"]')).toHaveText('—');
});

test('capture responsive previews using actual bundled statistics',async({page})=>{
 await page.emulateMedia({reducedMotion:'reduce'});
 for(const [name,width,height] of [['desktop',1440,900],['mobile',390,844]]){
   await page.setViewportSize({width,height});
   await page.goto(base);
   await expect(page.locator('[data-metric-status]')).not.toContainText('load when available');
   await page.screenshot({path:'test-results/landing-'+name+'.png',fullPage:true,animations:'disabled'});
 }
});

test('strict black and white palette across website and diagrams',async({page})=>{
  await page.emulateMedia({reducedMotion:'reduce'});
  const black='rgb(0, 0, 0)',white='rgb(255, 255, 255)';
  for(const path of ['', 'downloads/','security/','privacy/','terms/','docs/','about/']){
    await page.goto(base+path);
    await expect(page.locator('body')).toHaveCSS('background-color',white);
    await expect(page.locator('.header')).toHaveCSS('background-color',black);
    await expect(page.locator('.header')).toHaveCSS('color',white);
    await expect(page.locator('footer')).toHaveCSS('background-color',white);
    await expect(page.locator('footer')).toHaveCSS('color',black);
    const offPalette=await page.evaluate(()=>{
      const allowed=new Set(['rgb(0, 0, 0)','rgb(255, 255, 255)','rgba(0, 0, 0, 0)']);
      return [...document.querySelectorAll('main, main h1, main h2, main p, main .diagram, main .diagram-node, main .diagram-node small, main .visual-download, main .button, main .notice, main .boundary, main .download-card, main .demo, main .privacy-band, main .visual-feature-section, main .visual-metrics')]
       .filter(e=>e.getClientRects().length)
       .flatMap(e=>['color','backgroundColor'].flatMap(prop=>allowed.has(getComputedStyle(e)[prop])?[]:[e.tagName+'.'+e.className+': '+prop+'='+getComputedStyle(e)[prop]]));
    });
    expect(offPalette).toEqual([]);
  }
});
