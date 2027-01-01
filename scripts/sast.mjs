import {readFile,readdir} from 'node:fs/promises';
import assert from 'node:assert/strict';
const src=async p=>readFile(p,'utf8');
const files=(await Promise.all(['vault','desktop','scripts'].map(async dir=>(await readdir(dir)).filter(f=>/\.(?:mjs|cjs|html)$/.test(f)&&f!=='sast.mjs').map(f=>dir+'/'+f)))).flat();
let checks=0;
function requireRule(name,condition){checks++;assert.ok(condition,name);console.log('PASS '+name);}
for(const file of files){
  const s=await src(file);
  requireRule(file+': no dynamic code evaluation',!/(?:\beval\s*\(|\bnew\s+Function\s*\()/u.test(s));
  requireRule(file+': no HTML injection sink',!/(?:\.innerHTML\s*=|\.outerHTML\s*=|insertAdjacentHTML\s*\(|document\.write\s*\()/u.test(s));
}
const app=await src('vault/app.mjs'),html=await src('vault/index.html'),crypto=await src('vault/crypto.mjs'),desktop=await src('desktop/main.cjs'),drive=await src('desktop/drive.cjs'),android=await src('android/app/src/main/java/com/passsphere/app/MainActivity.java'),api=await src('android/app/src/main/java/com/passsphere/app/DriveApi.java'),manifest=await src('android/app/src/main/AndroidManifest.xml'),extension=await src('scripts/extensions.mjs'),fill=await src('vault/fill.mjs');
requireRule('Vault strict CSP',html.includes("default-src 'none'; script-src 'self'")&&html.includes("connect-src 'none'")&&html.includes("form-action 'none'"));
requireRule('Existing vault reauthentication',app.includes('await openVault(original,currentPassword)')&&html.includes('id="currentMaster"'));
requireRule('Ciphertext-only local persistence/export',app.includes('commitCiphertext({storage:localStorage')&&app.includes('JSON.stringify(parseEnvelope(stored))'));
requireRule('Queued upload stops on lock',app.includes('s.consent===cloudConsent&&s.ticket===epoch')&&app.includes('if(!live(snapshot))continue'));
requireRule('Single active KDF',crypto.includes('if(deriving)throw')&&crypto.includes('deriving=false;}'));
requireRule('Authenticated encryption and non-extractable key',crypto.includes("name:'AES-GCM'")&&crypto.includes('tagLength:128')&&crypto.includes('false,[\'encrypt\',\'decrypt\']'));
requireRule('Desktop isolated sandbox',desktop.includes('nodeIntegration:false,contextIsolation:true,sandbox:true,webSecurity:true,devTools:false'));
requireRule('Desktop sender URI pinning',desktop.includes('e.senderFrame.url===vaultURL'));
requireRule('Desktop outbound renderer restriction',desktop.includes("urls:['http://*/*','https://*/*']")&&desktop.includes('callback({cancel:true})'));
requireRule('Native upload limits and redirect rejection',drive.includes('bounded(response,65536)')&&!drive.includes('response.json()')&&drive.includes("redirect:'error'"));
requireRule('Desktop canonical backup boundary',desktop.includes('canonicalEnvelope(raw)')&&desktop.includes('path.join(folder,name),canonical'));
requireRule('Android no cleartext or OS backup',manifest.includes('android:allowBackup="false"')&&manifest.includes('android:usesCleartextTraffic="false"'));
requireRule('Android WebView no file/content access',android.includes('s.setAllowFileAccess(false);s.setAllowContentAccess(false)'));
requireRule('Android restricted main frame and screenshot control',android.includes('!request.isForMainFrame()')&&android.includes('FLAG_SECURE'));
requireRule('Android canonical import/export & content-only picker',android.includes('DriveApi.canonical(raw)')&&android.includes('"content".equals(uri.getScheme())')&&android.includes('if(total>MAX)'));
requireRule('Android typed envelope validation',api.includes('v instanceof Number')&&api.includes('value instanceof String')&&api.includes('Base64.encodeToString(bytes,Base64.NO_WRAP)'));
requireRule('Android native network denies redirects',api.includes('setInstanceFollowRedirects(false)'));
requireRule('Android sensitive clipboard & autofill disabled',android.includes('android.content.extra.IS_SENSITIVE')&&android.includes('IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS'));
requireRule('Extension narrowly scoped permissions',extension.includes("manifest.permissions=['clipboardWrite','activeTab','scripting']")&&!extension.includes('host_permissions'));
requireRule('Autofill explicit top-frame visible HTTPS match',fill.includes("document.visibilityState!=='visible'")&&fill.includes('location.origin!==expected')&&fill.includes('allFrames:false'));
requireRule('Cross-window exclusive compare-and-write',(await src('vault/storage.mjs')).includes("locks.request('passsphere.vault.write'")&&app.includes('valid:()=>ticket===epoch'));
requireRule('Native Drive connection binding',desktop.includes('connection!==driveConnection')&&android.includes('!driveConnection.equals(connection)'));
requireRule('Current derivation format default',crypto.includes('version=CURRENT_VERSION'));
console.log('Static security invariants passed: '+checks);
