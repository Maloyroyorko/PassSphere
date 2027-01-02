package com.passsphere.app;

import android.app.Activity;
import com.google.android.gms.auth.api.identity.Identity;
import com.google.android.gms.auth.api.identity.AuthorizationRequest;
import com.google.android.gms.auth.api.identity.AuthorizationResult;
import com.google.android.gms.auth.api.identity.RevokeAccessRequest;
import com.google.android.gms.common.api.Scope;
import org.json.JSONArray;
import java.util.Collections;
import java.util.HashSet;
import java.util.concurrent.ConcurrentHashMap;
import android.content.SharedPreferences;
import android.hardware.biometrics.BiometricManager;
import android.hardware.biometrics.BiometricPrompt;
import android.os.Build;
import android.os.CancellationSignal;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;
import java.security.KeyStore;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import android.content.Intent;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.IntentFilter;
import android.net.Uri;
import android.os.Bundle;
import android.webkit.*;
import android.view.WindowManager;
import android.widget.Toast;
import androidx.webkit.WebViewAssetLoader;
import org.json.JSONObject;
import java.io.OutputStream;
import java.io.InputStream;
import java.io.ByteArrayOutputStream;
import java.util.concurrent.atomic.AtomicReference;
import android.content.ClipboardManager;
import android.content.ClipData;
import android.os.PersistableBundle;
import java.security.MessageDigest;
import java.nio.charset.StandardCharsets;
import java.util.Set;

public final class MainActivity extends Activity {
    private static final String ORIGIN="https://appassets.androidplatform.net";
    private static final int IMPORT=101, EXPORT=102, MAX=2000000;
    private static final Set<String> ASSETS=new java.util.HashSet<>(java.util.Arrays.asList("/assets/index.html","/assets/style.css","/assets/app.mjs","/assets/crypto.mjs","/assets/fill.mjs","/assets/search.mjs","/assets/cloud.mjs","/assets/storage.mjs","/assets/attempts.mjs","/assets/vendor/scrypt.js","/assets/vendor/hmac.js","/assets/vendor/sha2.js","/assets/vendor/utils.js","/assets/vendor/_md.js","/assets/vendor/_u64.js"));
    private WebView web;
    private boolean importPending;
    private int pickerRequest;
    private boolean screenReceiverRegistered;
    private void signalLock(){if(web!=null)web.evaluateJavascript("window.dispatchEvent(new Event('passsphere-lock'))",null);}
    private final BroadcastReceiver screenLock=new BroadcastReceiver(){
        @Override public void onReceive(Context context,Intent intent){if(Intent.ACTION_SCREEN_OFF.equals(intent.getAction()))signalLock();}
    };
    private void openPicker(Intent intent,int request){
        if(pickerRequest!=0)throw new IllegalStateException("Picker already active");
        pickerRequest=request;
        try{startActivityForResult(intent,request);}catch(RuntimeException e){pickerRequest=0;throw e;}
    }
    private final AtomicReference<String> importResult=new AtomicReference<>();
    private byte[] clipboardDigest;
    private int clipboardGeneration;
    private String pendingExport;
    private static final int DRIVE_AUTH=103;
    private String driveToken,driveConnectId,driveConnection;
    private boolean driveBusy;
    private int driveGeneration;
    private final Set<String> driveFileIds=new HashSet<>();
    private final ConcurrentHashMap<String,String> driveResults=new ConcurrentHashMap<>();
    private JSONObject driveResult(boolean ok,String error){
        JSONObject result=new JSONObject();
        try{result.put("ok",ok);if(error!=null)result.put("error",error);}catch(Exception ignored){}
        return result;
    }
    private void driveResponse(String id,JSONObject response){
        if(id==null||web==null)return;
        driveResults.put(id,response.toString());
        web.evaluateJavascript("window.dispatchEvent(new CustomEvent('passsphere-drive',{detail:{id:"+JSONObject.quote(id)+"}}))",null);
        new android.os.Handler(android.os.Looper.getMainLooper()).postDelayed(()->driveResults.remove(id),60000);
    }
    private void driveFinish(String id,JSONObject response){driveBusy=false;driveConnectId=null;driveResponse(id,response);}
    private void acceptDrive(String id,AuthorizationResult r){
        if(r==null||r.getAccessToken()==null||r.getGrantedScopes()==null||!r.getGrantedScopes().contains(DriveApi.SCOPE)){
            driveFinish(id,driveResult(false,"Google Drive permission was not granted"));return;
        }
        String token=r.getAccessToken();int generation=driveGeneration;
        new Thread(()->{
            JSONObject response;
            try{DriveApi.list(token);response=driveResult(true,null);}
            catch(Exception e){response=driveResult(false,e instanceof DriveApi.DriveRequestException?e.getMessage():"Google Drive API check failed.");}
            final JSONObject result=response;
            runOnUiThread(()->{
                if(generation!=driveGeneration||!id.equals(driveConnectId))return;
                if(result.optBoolean("ok")){driveToken=token;driveConnection=java.util.UUID.randomUUID().toString();}
                driveFinish(id,result);
            });
        }).start();
    }
    private void driveRequestOnUi(String id,String action,String payload,String connection){
        if("status".equals(action)){
            JSONObject result=driveResult(true,null);try{result.put("oauthMode","public");result.put("connected",driveToken!=null);result.put("connection",driveConnection==null?JSONObject.NULL:driveConnection);}catch(Exception ignored){}
            driveResponse(id,result);return;
        }
        if("disconnect".equals(action)){
            if(driveBusy){driveResponse(id,driveResult(false,"Wait for the active Drive operation"));return;}
            driveToken=null;driveConnection=null;driveFileIds.clear();driveGeneration++;driveBusy=true;
            try{
                Identity.getAuthorizationClient(this).revokeAccess(RevokeAccessRequest.builder().setScopes(Collections.singletonList(new Scope(DriveApi.SCOPE))).build())
                    .addOnSuccessListener(this,unused->driveFinish(id,driveResult(true,null)))
                    .addOnFailureListener(this,e->driveFinish(id,driveResult(false,"Disconnected locally; revoke access in Google Account settings if needed")));
            }catch(Exception e){driveFinish(id,driveResult(false,"Disconnected locally; revoke access in Google Account settings if needed"));}
            return;
        }
        if(driveBusy){driveResponse(id,driveResult(false,"Another Drive operation is running"));return;}
        driveBusy=true;
        if("connect".equals(action)){
            if(driveToken!=null){driveFinish(id,driveResult(true,null));return;}
            driveConnectId=id;
            try{
                AuthorizationRequest request=AuthorizationRequest.builder().setRequestedScopes(Collections.singletonList(new Scope(DriveApi.SCOPE))).build();
                Identity.getAuthorizationClient(this).authorize(request).addOnSuccessListener(this,r->{
                    if(!id.equals(driveConnectId))return;
                    if(r.hasResolution()){
                        try{startIntentSenderForResult(r.getPendingIntent().getIntentSender(),DRIVE_AUTH,null,0,0,0);}
                        catch(Exception e){driveFinish(id,driveResult(false,"Google authorization unavailable"));}
                    }else acceptDrive(id,r);
                }).addOnFailureListener(this,e->driveFinish(id,driveResult(false,"Google authorization failed. Check Play Services and OAuth configuration.")));
            }catch(Exception e){driveFinish(id,driveResult(false,"Google authorization unavailable"));}
            return;
        }
        if(driveToken==null){driveFinish(id,driveResult(false,"Reconnect Google Drive"));return;}
        if(("upload".equals(action)&&(driveConnection==null||!driveConnection.equals(connection)||!DriveApi.encrypted(payload)))||("download".equals(action)&&!driveFileIds.contains(payload))||!("upload".equals(action)||"download".equals(action)||"list".equals(action))){
            driveFinish(id,driveResult(false,"Invalid Drive request"));return;
        }
        String token=driveToken;int generation=driveGeneration;
        new Thread(()->{
            JSONObject response;
            try{
                response=driveResult(true,null);
                if("upload".equals(action))response.put("receipt",DriveApi.upload(token,payload));
                else if("list".equals(action))response.put("files",DriveApi.list(token));
                else response.put("raw",DriveApi.download(token,payload));
            }catch(Exception e){response=driveResult(false,e instanceof DriveApi.DriveRequestException?e.getMessage():"Drive operation failed; reconnect or try again");}
            final JSONObject result=response;
            runOnUiThread(()->{
                if(generation!=driveGeneration){driveFinish(id,driveResult(false,"Disconnected"));return;}
                if(!result.optBoolean("ok")){driveToken=null;driveConnection=null;driveFileIds.clear();driveGeneration++;}
                else if("list".equals(action)){
                    driveFileIds.clear();JSONArray files=result.optJSONArray("files");
                    if(files!=null)for(int i=0;i<files.length();i++){JSONObject file=files.optJSONObject(i);if(file!=null)driveFileIds.add(file.optString("id"));}
                }
                driveFinish(id,result);
            });
        },"passsphere-drive").start();
    }
    private static final String BIO_ALIAS="PassSphere.biometric.v1";
    private boolean bioPending;
    private int bioGeneration;
    private CancellationSignal bioCancel;
    private SharedPreferences bioPrefs(){return getSharedPreferences("passsphere.biometric",MODE_PRIVATE);}
    private boolean biometricsAvailable(){
        if(Build.VERSION.SDK_INT<30)return false;
        BiometricManager manager=getSystemService(BiometricManager.class);
        return manager!=null&&manager.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)==BiometricManager.BIOMETRIC_SUCCESS;
    }
    private static KeyStore keyStore() throws Exception{
        KeyStore store=KeyStore.getInstance("AndroidKeyStore");store.load(null);return store;
    }
    private void clearBiometric(){
        bioPrefs().edit().clear().commit();
        try{keyStore().deleteEntry(BIO_ALIAS);}catch(Exception ignored){}
    }
    private boolean validBioId(String id){return id!=null&&id.matches("[0-9a-f-]{36}");}
    private boolean validBioSalt(String salt){return salt!=null&&salt.matches("[A-Za-z0-9+/]{22}==");}
    private void bioResponse(String id,boolean ok,String key){
        try{
            JSONObject detail=new JSONObject();detail.put("id",id);detail.put("ok",ok);
            if(key!=null)detail.put("key",key);
            if(web!=null)web.evaluateJavascript("window.dispatchEvent(new CustomEvent('passsphere-biometric',{detail:"+detail.toString()+"}))",null);
        }catch(Exception ignored){}
    }
    private void authenticateBio(String id,String salt,byte[] raw,boolean enroll){
        if(Build.VERSION.SDK_INT<30||!biometricsAvailable()||bioPending||!validBioId(id)||!validBioSalt(salt)){
            if(raw!=null)Arrays.fill(raw,(byte)0);bioResponse(id,false,null);return;
        }
        bioPending=true;final int generation=++bioGeneration;
        try{
            Cipher cipher=Cipher.getInstance("AES/GCM/NoPadding");
            if(enroll){
                clearBiometric();
                KeyGenerator generator=KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES,"AndroidKeyStore");
                generator.init(new KeyGenParameterSpec.Builder(BIO_ALIAS,KeyProperties.PURPOSE_ENCRYPT|KeyProperties.PURPOSE_DECRYPT)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setKeySize(256).setUserAuthenticationRequired(true)
                    .setUserAuthenticationParameters(0,KeyProperties.AUTH_BIOMETRIC_STRONG)
                    .setInvalidatedByBiometricEnrollment(true).build());
                cipher.init(Cipher.ENCRYPT_MODE,generator.generateKey());
            }else{
                if(!salt.equals(bioPrefs().getString("salt","")))throw new IllegalStateException();
                SecretKey key=(SecretKey)keyStore().getKey(BIO_ALIAS,null);
                byte[] iv=Base64.decode(bioPrefs().getString("iv",""),Base64.NO_WRAP);
                if(key==null||iv.length!=12)throw new IllegalStateException();
                cipher.init(Cipher.DECRYPT_MODE,key,new GCMParameterSpec(128,iv));
            }
            cipher.updateAAD(salt.getBytes(StandardCharsets.UTF_8));
            bioCancel=new CancellationSignal();
            BiometricPrompt prompt=new BiometricPrompt.Builder(this)
                .setTitle(enroll?"Enable PassSphere biometric unlock":"Unlock PassSphere")
                .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                .setNegativeButton("Use passphrase",getMainExecutor(),(dialog,which)->{})
                .build();
            prompt.authenticate(new BiometricPrompt.CryptoObject(cipher),bioCancel,getMainExecutor(),new BiometricPrompt.AuthenticationCallback(){
                @Override public void onAuthenticationError(int code,CharSequence error){
                    if(enroll)clearBiometric();if(raw!=null)Arrays.fill(raw,(byte)0);
                    bioPending=false;bioCancel=null;bioResponse(id,false,null);
                }
                @Override public void onAuthenticationSucceeded(BiometricPrompt.AuthenticationResult result){
                    byte[] plain=null;
                    try{
                        if(generation!=bioGeneration)throw new IllegalStateException();
                        Cipher authenticated=result.getCryptoObject().getCipher();
                        if(enroll){
                            byte[] wrapped=authenticated.doFinal(raw);
                            boolean saved=bioPrefs().edit().putString("salt",salt).putString("iv",Base64.encodeToString(authenticated.getIV(),Base64.NO_WRAP)).putString("wrapped",Base64.encodeToString(wrapped,Base64.NO_WRAP)).commit();
                            Arrays.fill(wrapped,(byte)0);
                            if(!saved)throw new IllegalStateException();
                            bioResponse(id,true,null);
                        }else{
                            byte[] wrapped=Base64.decode(bioPrefs().getString("wrapped",""),Base64.NO_WRAP);
                            if(wrapped.length!=48)throw new IllegalStateException();
                            plain=authenticated.doFinal(wrapped);
                            if(plain.length!=32)throw new IllegalStateException();
                            bioResponse(id,true,Base64.encodeToString(plain,Base64.NO_WRAP));
                        }
                    }catch(Exception e){if(enroll)clearBiometric();bioResponse(id,false,null);}
                    finally{if(raw!=null)Arrays.fill(raw,(byte)0);if(plain!=null)Arrays.fill(plain,(byte)0);bioPending=false;bioCancel=null;}
                }
            });
        }catch(Exception e){if(raw!=null)Arrays.fill(raw,(byte)0);if(enroll)clearBiometric();bioPending=false;bioCancel=null;bioResponse(id,false,null);}
    }
    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        IntentFilter screenFilter=new IntentFilter(Intent.ACTION_SCREEN_OFF);
        if(Build.VERSION.SDK_INT>=33)registerReceiver(screenLock,screenFilter,Context.RECEIVER_NOT_EXPORTED);
        else registerReceiver(screenLock,screenFilter);
        screenReceiverRegistered=true;
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        web=new WebView(this); setContentView(web);
        web.setImportantForAutofill(android.view.View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS);
        WebView.setWebContentsDebuggingEnabled(false);
        WebSettings s=web.getSettings();
        s.setJavaScriptEnabled(true);s.setDomStorageEnabled(true);s.setSaveFormData(false);
        s.setAllowFileAccess(false);s.setAllowContentAccess(false);
        s.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);
        s.setSupportMultipleWindows(false);s.setJavaScriptCanOpenWindowsAutomatically(false);
        CookieManager.getInstance().setAcceptCookie(false);
        WebViewAssetLoader loader=new WebViewAssetLoader.Builder()
                .addPathHandler("/assets/",new WebViewAssetLoader.AssetsPathHandler(this)).build();
        web.setWebViewClient(new WebViewClient(){
            @Override public boolean shouldOverrideUrlLoading(WebView view,WebResourceRequest request){return true;}
            @Override public WebResourceResponse shouldInterceptRequest(WebView view,WebResourceRequest request){
                Uri u=request.getUrl();
                if("https".equals(u.getScheme())&&"appassets.androidplatform.net".equals(u.getHost())&&u.getPort()==-1&&ASSETS.contains(u.getPath())&&(!request.isForMainFrame()||"/assets/index.html".equals(u.getPath()))){
                    WebResourceResponse response=loader.shouldInterceptRequest(u);
                    if(response!=null){
                        if(u.getPath().endsWith(".mjs")||u.getPath().endsWith(".js"))response.setMimeType("text/javascript");
                        return response;
                    }
                }
                return new WebResourceResponse("text/plain","UTF-8",403,"Forbidden",java.util.Collections.emptyMap(),null);
            }
        });
        web.setWebChromeClient(new WebChromeClient(){
            @Override public boolean onShowFileChooser(WebView view,ValueCallback<Uri[]> callback,FileChooserParams params){
                callback.onReceiveValue(null);return true;
            }
            @Override public void onPermissionRequest(PermissionRequest r){r.deny();}
        });
        web.addJavascriptInterface(new BackupBridge(),"PassSphereAndroid");
        web.loadUrl(ORIGIN+"/assets/index.html");
    }
    public final class BackupBridge {
        @JavascriptInterface public void driveRequest(String id,String action,String payload,String connection){
            if(!validBioId(id)||action==null||payload==null||payload.length()>MAX)return;
            runOnUiThread(()->driveRequestOnUi(id,action,payload,connection));
        }
        @JavascriptInterface public String takeDriveResult(String id){
            if(!validBioId(id))return "{}";
            String result=driveResults.remove(id);return result==null?"{}":result;
        }
        @JavascriptInterface public boolean biometricAvailable(){return biometricsAvailable();}
        @JavascriptInterface public boolean biometricEnabled(String salt){
            return validBioSalt(salt)&&biometricsAvailable()&&salt.equals(bioPrefs().getString("salt",""))&&bioPrefs().contains("wrapped");
        }
        @JavascriptInterface public void disableBiometric(){runOnUiThread(()->{bioGeneration++;if(bioCancel!=null)bioCancel.cancel();clearBiometric();});}
        @JavascriptInterface public void enrollBiometric(String id,String salt,String encoded){
            if(!validBioId(id)||!validBioSalt(salt)||encoded==null||!encoded.matches("[A-Za-z0-9+/]{43}="))return;
            byte[] raw;
            try{raw=Base64.decode(encoded,Base64.NO_WRAP);}catch(Exception e){return;}
            if(raw.length!=32){Arrays.fill(raw,(byte)0);return;}
            runOnUiThread(()->authenticateBio(id,salt,raw,true));
        }
        @JavascriptInterface public void unlockBiometric(String id,String salt){
            if(!validBioId(id)||!validBioSalt(salt))return;
            runOnUiThread(()->authenticateBio(id,salt,null,false));
        }
        @JavascriptInterface public void importEncrypted(){
            runOnUiThread(()->{
                if(importPending)return;
                importPending=true;importResult.set(null);
                Intent i=new Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType("*/*");
                try{openPicker(i,IMPORT);}catch(Exception e){importPending=false;toast("Backup provider unavailable");}
            });
        }
        @JavascriptInterface public String takeImportResult(){return importResult.getAndSet(null);}
        @JavascriptInterface public void copySecret(String value){
            if(value==null||value.length()>4096)return;
            runOnUiThread(()->copySensitive(value));
        }
        @JavascriptInterface public void exportEncrypted(String raw){
            String clean=DriveApi.canonical(raw);if(clean==null)return;
            runOnUiThread(()->{
                if(pendingExport!=null)return;
                pendingExport=clean;
                Intent i=new Intent(Intent.ACTION_CREATE_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType("application/json").putExtra(Intent.EXTRA_TITLE,"PassSphere.passsphere");
                try{openPicker(i,EXPORT);}catch(Exception e){pendingExport=null;toast("Backup provider unavailable");}
            });
        }
    }
    @Override protected void onActivityResult(int request,int result,Intent data){
        super.onActivityResult(request,result,data);
        if(request==pickerRequest)pickerRequest=0;
        if(request==DRIVE_AUTH){
            String id=driveConnectId;
            if(id!=null){
                try{
                    if(result!=RESULT_OK||data==null)driveFinish(id,driveResult(false,"Authorization cancelled"));
                    else acceptDrive(id,Identity.getAuthorizationClient(this).getAuthorizationResultFromIntent(data));
                }catch(Exception e){driveFinish(id,driveResult(false,"Authorization failed"));}
            }
            return;
        }
        Uri uri=result==RESULT_OK&&data!=null?data.getData():null;
        if(request==IMPORT&&importPending){
            if(uri!=null&&"content".equals(uri.getScheme())){
                new Thread(()->{
                    try(InputStream in=getContentResolver().openInputStream(uri);ByteArrayOutputStream out=new ByteArrayOutputStream()){
                        if(in==null)throw new IllegalStateException();
                        byte[] buf=new byte[8192];int n,total=0;
                        while((n=in.read(buf))!=-1){total+=n;if(total>MAX)throw new IllegalStateException();out.write(buf,0,n);}
                        String clean=DriveApi.canonical(new String(out.toByteArray(),StandardCharsets.UTF_8));
                        if(clean==null)throw new IllegalStateException();
                        runOnUiThread(()->{importPending=false;if(web!=null){importResult.set(clean);web.evaluateJavascript("window.dispatchEvent(new Event('passsphere-import'))",null);}});
                    }catch(Exception e){runOnUiThread(()->{importPending=false;toast("Invalid encrypted backup");});}
                },"passsphere-import").start();
            }else importPending=false;
        }
        if(request==EXPORT){
            String encrypted=pendingExport;pendingExport=null;
            if(uri!=null&&"content".equals(uri.getScheme())&&encrypted!=null){
                new Thread(()->{
                    try(OutputStream out=getContentResolver().openOutputStream(uri,"w")){
                        if(out==null)throw new IllegalStateException();
                        out.write(encrypted.getBytes(StandardCharsets.UTF_8));out.flush();
                        runOnUiThread(()->toast("Encrypted backup saved"));
                    }catch(Exception e){runOnUiThread(()->toast("Backup failed"));}
                }).start();
            }
        }
    }
    private static byte[] digest(String value)throws Exception{return MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8));}
    private void clearCopied(){
        try{
            ClipboardManager manager=getSystemService(ClipboardManager.class);
            if(clipboardDigest==null||manager==null||!manager.hasPrimaryClip())return;
            ClipData clip=manager.getPrimaryClip();
            if(clip!=null&&clip.getItemCount()==1&&clip.getItemAt(0).getText()!=null&&MessageDigest.isEqual(clipboardDigest,digest(clip.getItemAt(0).getText().toString()))){
                if(Build.VERSION.SDK_INT>=28)manager.clearPrimaryClip();else manager.setPrimaryClip(ClipData.newPlainText("",""));
            }
        }catch(Exception ignored){}finally{if(clipboardDigest!=null)Arrays.fill(clipboardDigest,(byte)0);clipboardDigest=null;}
    }
    private void copySensitive(String value){
        try{
            ClipboardManager manager=getSystemService(ClipboardManager.class);if(manager==null)return;
            ClipData clip=ClipData.newPlainText("PassSphere",value);
            PersistableBundle flags=new PersistableBundle();flags.putBoolean("android.content.extra.IS_SENSITIVE",true);clip.getDescription().setExtras(flags);
            if(clipboardDigest!=null)Arrays.fill(clipboardDigest,(byte)0);
            clipboardDigest=digest(value);manager.setPrimaryClip(clip);int generation=++clipboardGeneration;
            new android.os.Handler(android.os.Looper.getMainLooper()).postDelayed(()->{if(generation==clipboardGeneration)clearCopied();},30000);
        }catch(Exception ignored){}
    }
    private void toast(String message){Toast.makeText(this,message,Toast.LENGTH_SHORT).show();}
    @Override protected void onPause(){if(pickerRequest==0)signalLock();super.onPause();}
    @Override protected void onResume(){super.onResume();if(web!=null)web.evaluateJavascript("window.dispatchEvent(new Event('passsphere-resume'))",null);}
    @Override protected void onDestroy(){if(screenReceiverRegistered){unregisterReceiver(screenLock);screenReceiverRegistered=false;}driveToken=null;driveConnection=null;driveGeneration++;driveResults.clear();if(bioCancel!=null)bioCancel.cancel();pendingExport=null;importResult.set(null);clearCopied();bioGeneration++;if(web!=null){web.removeJavascriptInterface("PassSphereAndroid");web.destroy();web=null;}super.onDestroy();}
}
