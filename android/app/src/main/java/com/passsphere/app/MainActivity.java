package com.passsphere.app;

import android.app.Activity;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.webkit.*;
import android.view.WindowManager;
import android.widget.Toast;
import androidx.webkit.WebViewAssetLoader;
import org.json.JSONObject;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Set;

public final class MainActivity extends Activity {
    private static final String ORIGIN="https://appassets.androidplatform.net";
    private static final int IMPORT=101, EXPORT=102, MAX=2000000;
    private static final Set<String> ASSETS=new java.util.HashSet<>(java.util.Arrays.asList("/assets/index.html","/assets/style.css","/assets/app.mjs","/assets/crypto.mjs"));
    private WebView web;
    private ValueCallback<Uri[]> fileCallback;
    private String pendingExport;
    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        web=new WebView(this); setContentView(web);
        WebView.setWebContentsDebuggingEnabled(false);
        WebSettings s=web.getSettings();
        s.setJavaScriptEnabled(true);s.setDomStorageEnabled(true);
        s.setAllowFileAccess(false);s.setAllowContentAccess(true);
        s.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);
        s.setSupportMultipleWindows(false);s.setJavaScriptCanOpenWindowsAutomatically(false);
        CookieManager.getInstance().setAcceptCookie(false);
        WebViewAssetLoader loader=new WebViewAssetLoader.Builder()
                .addPathHandler("/assets/",new WebViewAssetLoader.AssetsPathHandler(this)).build();
        web.setWebViewClient(new WebViewClient(){
            @Override public boolean shouldOverrideUrlLoading(WebView view,WebResourceRequest request){return true;}
            @Override public WebResourceResponse shouldInterceptRequest(WebView view,WebResourceRequest request){
                Uri u=request.getUrl();
                if("https".equals(u.getScheme())&&"appassets.androidplatform.net".equals(u.getHost())&&u.getPort()==-1&&ASSETS.contains(u.getPath())){
                    WebResourceResponse response=loader.shouldInterceptRequest(u);
                    if(response!=null){
                        if(u.getPath().endsWith(".mjs"))response.setMimeType("text/javascript");
                        return response;
                    }
                }
                return new WebResourceResponse("text/plain","UTF-8",403,"Forbidden",java.util.Collections.emptyMap(),null);
            }
        });
        web.setWebChromeClient(new WebChromeClient(){
            @Override public boolean onShowFileChooser(WebView view,ValueCallback<Uri[]> callback,FileChooserParams params){
                if(fileCallback!=null)fileCallback.onReceiveValue(null);
                fileCallback=callback;
                Intent i=new Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType("*/*");
                try{startActivityForResult(i,IMPORT);}catch(Exception e){fileCallback.onReceiveValue(null);fileCallback=null;}
                return true;
            }
            @Override public void onPermissionRequest(PermissionRequest r){r.deny();}
        });
        web.addJavascriptInterface(new BackupBridge(),"PassSphereAndroid");
        web.loadUrl(ORIGIN+"/assets/index.html");
    }
    public final class BackupBridge {
        @JavascriptInterface public void exportEncrypted(String raw){
            if(raw==null||raw.length()>MAX)return;
            try{
                JSONObject o=new JSONObject(raw);
                if(!"PassSphere".equals(o.optString("format"))||o.optInt("version")!=1||
                   !"AES-256-GCM".equals(o.optString("cipher"))||!"PBKDF2-SHA256".equals(o.optString("kdf"))||
                   o.optInt("iterations")!=600000||o.optString("data").length()<24)return;
            }catch(Exception e){return;}
            runOnUiThread(()->{
                if(pendingExport!=null)return;
                pendingExport=raw;
                Intent i=new Intent(Intent.ACTION_CREATE_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType("application/json").putExtra(Intent.EXTRA_TITLE,"PassSphere.passsphere");
                try{startActivityForResult(i,EXPORT);}catch(Exception e){pendingExport=null;toast("Backup provider unavailable");}
            });
        }
    }
    @Override protected void onActivityResult(int request,int result,Intent data){
        super.onActivityResult(request,result,data);
        Uri uri=result==RESULT_OK&&data!=null?data.getData():null;
        if(request==IMPORT&&fileCallback!=null){fileCallback.onReceiveValue(uri==null?null:new Uri[]{uri});fileCallback=null;}
        if(request==EXPORT){
            String encrypted=pendingExport;pendingExport=null;
            if(uri!=null&&encrypted!=null){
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
    private void toast(String message){Toast.makeText(this,message,Toast.LENGTH_SHORT).show();}
    @Override protected void onPause(){if(web!=null)web.evaluateJavascript("window.dispatchEvent(new Event('passsphere-lock'))",null);super.onPause();}
    @Override protected void onDestroy(){pendingExport=null;if(fileCallback!=null)fileCallback.onReceiveValue(null);if(web!=null){web.removeJavascriptInterface("PassSphereAndroid");web.destroy();}super.onDestroy();}
}
