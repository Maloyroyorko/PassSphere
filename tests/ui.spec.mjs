import {test,expect} from '@playwright/test';
import {createServer} from 'node:http';
import {readFile} from 'node:fs/promises';
import {fileURLToPath} from 'node:url';
test.setTimeout(90000);
const root=new URL('../vault/',import.meta.url);
const assets=new Map([['/','index.html'],['/index.html','index.html'],['/app.mjs','app.mjs'],['/crypto.mjs','crypto.mjs'],['/fill.mjs','fill.mjs'],['/search.mjs','search.mjs'],['/cloud.mjs','cloud.mjs'],['/storage.mjs','storage.mjs'],['/attempts.mjs','attempts.mjs'],['/style.css','style.css']]);
for(const name of ['scrypt','hmac','sha2','utils','_md','_u64'])assets.set('/vendor/'+name+'.js','vendor/'+name+'.js');
let server,base;
test.beforeAll(async()=>{
  server=createServer(async(req,res)=>{
    const name=assets.get(req.url);
    if(!name){res.writeHead(404);res.end();return;}
    const type=(name.endsWith('.mjs')||name.endsWith('.js'))?'text/javascript':name.endsWith('.css')?'text/css':'text/html';
    res.writeHead(200,{'Content-Type':type,'Cache-Control':'no-store'});
    res.end(await readFile(fileURLToPath(new URL(name,root))));
  });
  await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
  base='http://127.0.0.1:'+server.address().port+'/';
});
test.afterAll(async()=>{server.closeAllConnections();await new Promise(resolve=>server.close(resolve));});
const old='synthetic-original-master-passphrase';
const next='synthetic-rotated-master-passphrase';
test('create, save, lock, reopen, rotate and restore encrypted backup',async({page})=>{
  await page.goto(base);
  await page.locator('#master').fill(old);
  await page.locator('#confirm').fill(old);
  await page.locator('#unlockBtn').click();
  await expect(page.locator('#status')).toHaveText('Unlocked');
  await page.locator('#addBtn').click();
  await page.locator('#title').fill('Synthetic Login');
  await page.locator('#username').fill('demo@example.invalid');
  await page.locator('#password').fill('synthetic-site-password');
  await page.locator('#url').fill('https://example.invalid');
  await page.locator('#entryForm button[type=submit]').click();
  await expect(page.locator('#count')).toHaveText('1');
  const raw=await page.evaluate(()=>localStorage.getItem('passsphere.v1.encrypted'));
  expect(raw).not.toContain('synthetic-site-password');
  await page.locator('#lockBtn').click();
  await expect(page.locator('#status')).toHaveText('Locked');
  await expect(page.locator('#entries')).toBeEmpty();
  await page.reload();
  await page.locator('#master').fill(old);
  await page.locator('#unlockBtn').click();
  await expect(page.locator('#entries')).toContainText('Synthetic Login');
  await page.locator('#rotateBtn').click();
  await page.locator('#oldMaster').fill(old);
  await page.locator('#newMaster').fill(next);
  await page.locator('#newConfirm').fill(next);
  await page.locator('#rotateForm button[type=submit]').click();
  await expect(page.locator('#status')).toHaveText('Locked');
  await page.locator('#master').fill(next);
  await page.locator('#unlockBtn').click();
  await expect(page.locator('#entries')).toContainText('Synthetic Login');
  await page.locator('#lockBtn').click();
  await page.locator('#importFile').setInputFiles({name:'synthetic.passsphere',mimeType:'application/json',buffer:Buffer.from(raw)});
  await expect(page.locator('#gateTitle')).toHaveText('Restore backup');
  await page.locator('#master').fill(old);
  await page.locator('#currentMaster').fill(next);
  page.once('dialog',d=>d.accept());
  await page.locator('#unlockBtn').click();
  await expect(page.locator('#entries')).toContainText('Synthetic Login');
  await page.locator('#lockBtn').click();
  await expect(page.locator('#password')).toHaveValue('');
});
test('inactivity removes rendered vault contents and requires unlock again',async({page})=>{
  await page.clock.install();
  await page.goto(base);
  await page.locator('#master').fill(old);
  await page.locator('#confirm').fill(old);
  await page.locator('#unlockBtn').click();
  await expect(page.locator('#status')).toHaveText('Unlocked');
  await page.locator('#addBtn').click();
  await page.locator('#title').fill('Unsaved synthetic secret');
  await page.clock.fastForward(121000);
  await expect(page.locator('#status')).toHaveText('Locked');
  await expect(page.locator('#title')).toHaveValue('');
  await expect(page.locator('#entries')).toBeEmpty();
});

test('site-name search, category, favorites and configurable lock',async({page})=>{
  await page.goto(base);
  await page.locator('#master').fill(old);await page.locator('#confirm').fill(old);await page.locator('#unlockBtn').click();
  await expect(page.locator('#status')).toHaveText('Unlocked');
  for(const [name,url,category] of [['Facebook','https://facebook.example.invalid','Social'],['GitHub','https://github.example.invalid','Work']]){
    await page.locator('#addBtn').click();await page.locator('#title').fill(name);await page.locator('#url').fill(url);await page.locator('#category').fill(category);
    await page.locator('#entryForm button[type=submit]').click();await expect(page.locator('#editor')).toBeHidden();
  }
  await page.locator('#search').fill('FACEBOOK');await expect(page.locator('#entries')).toContainText('Facebook');await expect(page.locator('#entries')).not.toContainText('GitHub');
  await page.getByRole('button',{name:'Add favorite'}).click();await expect(page.getByRole('button',{name:'Remove favorite'})).toBeVisible();
  await page.locator('#search').fill('');await page.locator('#favoriteBtn').click();await expect(page.locator('#entries')).not.toContainText('GitHub');
  await page.locator('#allBtn').click();await page.locator('#categoryFilter').selectOption('Work');await expect(page.locator('#entries')).toContainText('GitHub');await expect(page.locator('#entries')).not.toContainText('Facebook');
  await page.locator('#settingsBtn').click();await page.locator('#idleSelect').selectOption('5');
  await expect(page.locator('#lockLabel')).toHaveText('Auto-lock after 5 minutes');
  await page.locator('#lockBtn').click();await expect(page.locator('#search')).toHaveValue('');await expect(page.locator('#entries')).toBeEmpty();
});
test('Drive history restore stages ciphertext and still requires its master passphrase',async({page})=>{
  const {newSalt,derive,seal}=await import('../vault/crypto.mjs');
  const salt=newSalt(),key=await derive(old,salt);
  const raw=await seal([{id:crypto.randomUUID(),title:'Facebook backup',username:'demo@example.invalid',password:'synthetic-password',url:'https://facebook.example.invalid',notes:'',category:'Social'}],key,salt);
  await page.addInitScript(({raw})=>{
    window.PassSphereDesktop={
      backupStatus:async()=>false,writeBackup:async()=> 'disabled',
      driveRequest:async(action,payload)=>action==='status'?{ok:true,connected:true}:action==='list'?{ok:true,files:[{id:'sample',name:'PassSphere-test.passsphere',modified:'2026-12-31'}]}:action==='download'&&payload==='sample'?{ok:true,raw}:{ok:false}
    };
  },{raw});
  await page.goto(base);await page.locator('#cloudRestoreBtn').click();
  await page.getByRole('button',{name:/PassSphere-test.passsphere/}).click();
  await expect(page.locator('#gateTitle')).toHaveText('Restore backup');
  await expect(page.locator('#status')).toHaveText('Locked');
  expect(await page.evaluate(()=>localStorage.getItem('passsphere.v1.encrypted'))).toBeNull();
  await page.locator('#master').fill(old);await page.locator('#unlockBtn').click();
  await expect(page.locator('#entries')).toContainText('Facebook backup');
});
test('legacy backup upgrades with a fresh salt only after successful passphrase authentication',async({page})=>{
  const {newSalt,derive,seal}=await import('../vault/crypto.mjs');
  const salt=newSalt(),key=await derive(old,salt,1);
  const raw=await seal([],key,salt,1);
  await page.goto(base);
  await page.locator('#importFile').setInputFiles({name:'legacy.passsphere',mimeType:'application/json',buffer:Buffer.from(raw)});
  await expect(page.locator('#gateTitle')).toHaveText('Restore backup');
  await page.locator('#master').fill('wrong-password');await page.locator('#unlockBtn').click();
  await expect(page.locator('#notice')).toContainText('Unable to unlock');
  expect(await page.evaluate(()=>localStorage.getItem('passsphere.v1.encrypted'))).toBeNull();
  await page.waitForTimeout(2100);
  await page.locator('#master').fill(old);await page.locator('#unlockBtn').click();
  await expect(page.locator('#status')).toHaveText('Unlocked',{timeout:15000});
  const migrated=JSON.parse(await page.evaluate(()=>localStorage.getItem('passsphere.v1.encrypted')));
  expect(migrated.version).toBe(2);expect(migrated.salt).not.toBe(salt);
  await page.locator('#lockBtn').click();
  await expect(page.locator('#lockedBackupBtn')).toHaveCount(0);
});

test('existing vault replacement requires the current local passphrase',async({page})=>{
  const {newSalt,derive,seal}=await import('../vault/crypto.mjs');
  const salt=newSalt(),k=await derive(next,salt,1),backup=await seal([],k,salt,1);
  await page.goto(base);await page.locator('#master').fill(old);await page.locator('#confirm').fill(old);await page.locator('#unlockBtn').click();
  await expect(page.locator('#status')).toHaveText('Unlocked');
  const original=await page.evaluate(()=>localStorage.getItem('passsphere.v1.encrypted'));
  await page.locator('#lockBtn').click();
  await page.locator('#importFile').setInputFiles({name:'candidate.passsphere',mimeType:'application/json',buffer:Buffer.from(backup)});
  await expect(page.locator('#currentMaster')).toBeVisible();
  await page.locator('#master').fill(next);await page.locator('#currentMaster').fill('incorrect-current');await page.locator('#unlockBtn').click();
  await expect(page.locator('#notice')).toContainText('Unable to unlock',{timeout:15000});
  expect(await page.evaluate(()=>localStorage.getItem('passsphere.v1.encrypted'))).toBe(original);
  await expect(page.locator('#status')).toHaveText('Locked');
});
test('stale auto-backup consent cannot upload across lock and renewed connection',async({page})=>{
  await page.addInitScript(()=>{
    window.backupTest={connection:'connection-a',defer:false,resolve:null,uploads:[]};
    window.PassSphereDesktop={
      backupStatus:async()=>false,writeBackup:async()=> 'disabled',
      driveRequest:async(action,payload,connection)=>{
        const t=window.backupTest;
        if(action==='status'){
          if(t.defer){t.defer=false;return new Promise(resolve=>{t.resolve=resolve;});}
          return {ok:true,connected:true,connection:t.connection};
        }
        if(action==='upload'){t.uploads.push({connection,payload});return {ok:connection===t.connection,receipt:{id:'sample',name:'PassSphere-synthetic.passsphere'}};}
        return {ok:false};
      }
    };
  });
  await page.goto(base);await page.locator('#master').fill(old);await page.locator('#confirm').fill(old);await page.locator('#unlockBtn').click();
  await expect(page.locator('#status')).toHaveText('Unlocked');
  await page.locator('#driveBtn').click();await expect(page.locator('#cloudAuto')).toBeEnabled();
  await page.evaluate(()=>window.backupTest.defer=true);
  await page.locator('#cloudAuto').check();
  await expect.poll(()=>page.evaluate(()=>typeof window.backupTest.resolve)).toBe('function');
  await page.locator('#lockBtn').click();
  await page.evaluate(()=>window.backupTest.connection='connection-b');
  await page.locator('#master').fill(old);await page.locator('#unlockBtn').click();
  await expect(page.locator('#status')).toHaveText('Unlocked');
  await page.locator('#driveBtn').click();await expect(page.locator('#cloudAuto')).toBeEnabled();
  await page.locator('#cloudAuto').check();
  await page.evaluate(()=>window.backupTest.resolve({ok:true,connected:true,connection:'connection-a'}));
  await expect.poll(()=>page.evaluate(()=>window.backupTest.uploads.map(x=>x.connection))).toEqual(['connection-b']);
});
test('cancel staged restore clears passphrases and preserves current vault',async({page})=>{
  const {newSalt,derive,seal}=await import('../vault/crypto.mjs');
  const salt=newSalt(),key=await derive(next,salt,1),raw=await seal([],key,salt,1);
  await page.goto(base);await page.locator('#master').fill(old);await page.locator('#confirm').fill(old);await page.locator('#unlockBtn').click();
  await expect(page.locator('#status')).toHaveText('Unlocked');
  const original=await page.evaluate(()=>localStorage.getItem('passsphere.v1.encrypted'));
  await page.locator('#lockBtn').click();
  await page.locator('#importFile').setInputFiles({name:'candidate.passsphere',mimeType:'application/json',buffer:Buffer.from(raw)});
  await expect(page.locator('#cancelRestoreBtn')).toBeVisible();
  await page.locator('#master').fill(next);await page.locator('#currentMaster').fill(old);
  await page.locator('#cancelRestoreBtn').click();
  await expect(page.locator('#master')).toHaveValue('');await expect(page.locator('#currentMaster')).toHaveValue('');
  await expect(page.locator('#gateTitle')).toHaveText('Unlock your vault');
  expect(await page.evaluate(()=>localStorage.getItem('passsphere.v1.encrypted'))).toBe(original);
});


test('native picker preserves unlock below two minutes and never extends inactivity',async({page})=>{
  await page.clock.install();
  await page.addInitScript(()=>{
    window.PassSphereDesktop={backupStatus:async()=>false,writeBackup:async()=> 'disabled',exportBackup:()=>new Promise(resolve=>{window.finishPicker=resolve;})};
  });
  await page.goto(base);
  await page.locator('#master').fill(old);await page.locator('#confirm').fill(old);await page.locator('#unlockBtn').click();
  await expect(page.locator('#status')).toHaveText('Unlocked');
  await page.locator('#backupBtn').click();
  await page.clock.fastForward(110000);
  await expect(page.locator('#status')).toHaveText('Unlocked');
  await page.evaluate(()=>window.finishPicker('saved'));
  await page.clock.fastForward(11000);
  await expect(page.locator('#status')).toHaveText('Locked');
  await page.locator('#master').fill(old);await page.locator('#unlockBtn').click();
  await expect(page.locator('#status')).toHaveText('Unlocked');
  await page.evaluate(()=>window.dispatchEvent(new Event('passsphere-lock')));
  await expect(page.locator('#status')).toHaveText('Locked');
});


test('wrong passphrase lockout grows and survives reload; locked export is absent',async({page})=>{
  await page.clock.install();
  await page.goto(base);
  await page.locator('#master').fill(old);await page.locator('#confirm').fill(old);await page.locator('#unlockBtn').click();
  await expect(page.locator('#status')).toHaveText('Unlocked');
  await page.locator('#lockBtn').click();
  await expect(page.locator('#lockedBackupBtn')).toHaveCount(0);
  await expect(page.locator('#backupBtn')).toBeHidden();
  for(const delay of [2000,2000,2000,2000,60000,120000]){
    await page.locator('#master').fill('synthetic-wrong-passphrase');await page.locator('#unlockBtn').click();
    await expect(page.locator('#attemptStatus')).toContainText('Retry in');
    await expect(page.locator('#unlockBtn')).toBeDisabled();
    if(delay===60000){
      await page.reload();await expect(page.locator('#unlockBtn')).toBeDisabled();
      await page.clock.fastForward(30000);await expect(page.locator('#unlockBtn')).toBeDisabled();
      await page.clock.fastForward(31000);
    }else await page.clock.fastForward(delay+1000);
    await expect(page.locator('#unlockBtn')).toBeEnabled();
  }
  await page.locator('#master').fill(old);await page.locator('#unlockBtn').click();
  await expect(page.locator('#status')).toHaveText('Unlocked');
  await page.locator('#lockBtn').click();await expect(page.locator('#attemptStatus')).toHaveText('');
});

test('favorite filter and star never trigger backup; locked UI cannot export',async({page})=>{
  await page.addInitScript(()=>{
    window.backupCalls=0;
    window.PassSphereDesktop={backupStatus:async()=>true,writeBackup:async()=>{window.backupCalls++;return 'saved';},exportBackup:async()=>{window.backupCalls++;return 'saved';}};
  });
  await page.goto(base);await page.locator('#master').fill(old);await page.locator('#confirm').fill(old);await page.locator('#unlockBtn').click();
  await expect(page.locator('#status')).toHaveText('Unlocked');
  await page.locator('#addBtn').click();await page.locator('#title').fill('Example');await page.locator('#password').fill('synthetic-password');await page.locator('#entryForm button[type=submit]').click();
  await expect(page.locator('#entries')).toContainText('Example');
  const before=await page.evaluate(()=>window.backupCalls);
  await page.getByRole('button',{name:'Add favorite'}).click();await expect(page.getByRole('button',{name:'Remove favorite'})).toBeVisible();
  await page.locator('#favoriteBtn').click();await expect(page.locator('#entries')).toContainText('Example');
  expect(await page.evaluate(()=>window.backupCalls)).toBe(before);
  await page.locator('#lockBtn').click();await page.locator('#backupBtn').evaluate(b=>b.click());
  expect(await page.evaluate(()=>window.backupCalls)).toBe(before);
});

test('failed attempt threshold is configurable only in the unlocked vault and persists',async({page})=>{
  await page.clock.install();await page.goto(base);
  await page.locator('#master').fill(old);await page.locator('#confirm').fill(old);await page.locator('#unlockBtn').click();
  await expect(page.locator('#status')).toHaveText('Unlocked');
  await page.locator('#settingsBtn').click();
  await expect(page.locator('#attemptLimit')).toHaveValue('5');
  await page.locator('#attemptLimit').selectOption('3');
  await page.locator('#lockBtn').click();await page.reload();
  await expect(page.locator('#attemptLimit')).toBeHidden();
  for(let i=0;i<3;i++){
    await page.locator('#master').fill('synthetic-wrong-passphrase');await page.locator('#unlockBtn').click();
    await expect(page.locator('#attemptStatus')).toContainText('Retry in');
    await page.clock.fastForward(3000);
    if(i<2)await expect(page.locator('#unlockBtn')).toBeEnabled();
    else await expect(page.locator('#unlockBtn')).toBeDisabled();
  }
  await page.clock.fastForward(60000);
  await page.locator('#master').fill(old);await page.locator('#unlockBtn').click();
  await expect(page.locator('#status')).toHaveText('Unlocked');
  await page.locator('#settingsBtn').click();await expect(page.locator('#attemptLimit')).toHaveValue('3');
});

test('Drive authorization survives the required background lock and reopens only after unlock',async({page})=>{
  await page.addInitScript(()=>{
    let connected=false;window.uploads=0;window.connections=0;window.copiedLink='';
    window.PassSphereDesktop={
      backupStatus:async()=>false,writeBackup:async()=> 'disabled',copySecret:async value=>{window.copiedLink=value;},
      driveRequest:async(action,payload,connection)=>{
        if(action==='status')return {ok:true,connected,connection:connected?'synthetic-connection':null,oauthMode:'public'};
        if(action==='connect'){window.connections++;return new Promise(resolve=>{window.finishOAuth=()=>{connected=true;resolve({ok:true});};});}
        if(action==='upload'){window.uploads++;return {ok:connected&&connection==='synthetic-connection'&&typeof payload==='string'&&!payload.includes('synthetic-original-master-passphrase'),receipt:{id:'receipt-1',name:'PassSphere-confirmed.passsphere'}};}
        return {ok:false};
      }
    };
  });
  await page.goto(base);
  await page.locator('#master').fill(old);await page.locator('#confirm').fill(old);await page.locator('#unlockBtn').click();
  await expect(page.locator('#status')).toHaveText('Unlocked');
  await page.locator('#driveBtn').click();await expect(page.locator('#cloudConnect')).toBeEnabled();
  await page.locator('#cloudConnect').click();
  await expect(page.locator('#cloudStatus')).toContainText('Connecting to Google');
  await expect(page.locator('#cloudConnect')).toBeDisabled();
  await expect(page.locator('#cloudNow')).toBeDisabled();
  await page.evaluate(()=>window.dispatchEvent(new Event('passsphere-lock')));
  await expect(page.locator('#status')).toHaveText('Locked');
  await expect(page.locator('#entries')).toBeEmpty();
  await expect(page.locator('#driveGateStatus')).toContainText('authorization in progress');
  await page.evaluate(()=>window.finishOAuth());
  await expect(page.locator('#driveGateStatus')).toContainText('Google Drive connected');
  await expect(page.locator('#cloudPanel')).toBeHidden();
  await page.locator('#cloudNow').evaluate(b=>b.click());
  expect(await page.evaluate(()=>window.uploads)).toBe(0);
  await page.locator('#master').fill(old);await page.locator('#unlockBtn').click();
  await expect(page.locator('#cloudPanel')).toBeVisible();
  await expect(page.locator('#cloudStatus')).toHaveText('Connected for this session');
  await expect(page.locator('#cloudNow')).toBeEnabled();
  await expect(page.locator('#cloudAuto')).not.toBeChecked();
  await page.locator('#cloudNow').click();
  await expect(page.locator('#cloudLast')).toContainText('PassSphere-confirmed.passsphere');
  await page.locator('#copyDriveLink').click();
  expect(await page.evaluate(()=>window.copiedLink)).toBe('https://drive.google.com/file/d/receipt-1/view');
  await page.locator('#lockBtn').click();await expect(page.locator('#cloudReceipt')).toBeHidden();
  expect(await page.evaluate(()=>[window.connections,window.uploads])).toEqual([1,1]);
});

test('callback without an established Drive connection does not claim success',async({page})=>{
  await page.addInitScript(()=>{
    window.PassSphereDesktop={backupStatus:async()=>false,writeBackup:async()=> 'disabled',driveRequest:async action=>action==='connect'?{ok:true}:{ok:true,connected:false,connection:null,oauthMode:'public'}};
  });
  await page.goto(base);
  await page.locator('#master').fill(old);await page.locator('#confirm').fill(old);await page.locator('#unlockBtn').click();
  await expect(page.locator('#status')).toHaveText('Unlocked');
  await page.locator('#driveBtn').click();await expect(page.locator('#cloudConnect')).toBeEnabled();
  await page.locator('#cloudConnect').click();
  await expect(page.locator('#notice')).toContainText('connection could not be confirmed');
  await expect(page.locator('#cloudStatus')).toContainText('Not connected');
  await expect(page.locator('#cloudNow')).toBeDisabled();
});

test('vault retains the original adaptive light and dark palettes',async({page})=>{
  for(const colorScheme of ['dark','light']){
    await page.emulateMedia({colorScheme});await page.goto(base);
    const dark=colorScheme==='dark';
    await expect(page.locator('header')).toHaveCSS('background-color',dark?'rgb(27, 30, 28)':'rgb(255, 255, 255)');
    await expect(page.locator('#gate')).toHaveCSS('background-color',dark?'rgb(27, 30, 28)':'rgb(255, 255, 255)');
    await expect(page.locator('#master')).toHaveCSS('background-color',dark?'rgb(17, 19, 18)':'rgb(245, 245, 243)');
  }
});
