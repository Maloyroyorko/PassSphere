import {_electron as electron,expect} from '@playwright/test';
import {mkdtemp,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import path from 'node:path';
const dir=await mkdtemp(path.join(tmpdir(),'passsphere-smoke-'));
let app;
try{
 app=await electron.launch({args:['.','--user-data-dir='+dir],timeout:60000});
 const page=await app.firstWindow({timeout:60000});
 await page.waitForLoadState('domcontentloaded');
 await expect(page.locator('#status')).toHaveText('Locked');
 const native=await page.evaluate(async()=>({backup:await window.PassSphereDesktop.backupStatus(),drive:await window.PassSphereDesktop.driveRequest('status',''),hasNode:typeof window.require}));
 if(native.backup||native.drive.connected||native.hasNode!=='undefined')throw Error('Unexpected native boundary state');
 const phrase='synthetic-desktop-smoke-passphrase-only';
 await page.locator('#master').fill(phrase);await page.locator('#confirm').fill(phrase);await page.locator('#unlockBtn').click();
 await expect(page.locator('#status')).toHaveText('Unlocked',{timeout:20000});
 await page.locator('#addBtn').click();await page.locator('#title').fill('Synthetic smoke');await page.locator('#password').fill('synthetic-not-a-real-secret');
 await page.locator('#entryForm button[type=submit]').click();await expect(page.locator('#entries')).toContainText('Synthetic smoke');
 const raw=await page.evaluate(()=>localStorage.getItem('passsphere.v1.encrypted'));
 if(!raw||raw.includes('synthetic-not-a-real-secret')||JSON.parse(raw).version!==2)throw Error('Encrypted persistence check failed');
 await page.locator('#lockBtn').click();await expect(page.locator('#entries')).toBeEmpty();
 await page.locator('#master').fill(phrase);await page.locator('#unlockBtn').click();await expect(page.locator('#entries')).toContainText('Synthetic smoke',{timeout:20000});
 await page.locator('#lockBtn').click();await expect(page.locator('#status')).toHaveText('Locked');
 console.log('Electron native runtime smoke passed');
}finally{if(app)await app.close();await rm(dir,{recursive:true,force:true});}
