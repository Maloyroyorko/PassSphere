package com.passsphere.app;

import android.view.View;
import android.view.ViewGroup;
import android.view.WindowManager;
import android.webkit.WebView;
import androidx.lifecycle.Lifecycle;
import androidx.test.core.app.ActivityScenario;
import androidx.test.ext.junit.runners.AndroidJUnit4;
import org.junit.Test;
import org.junit.runner.RunWith;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import static org.junit.Assert.*;

@RunWith(AndroidJUnit4.class)
public class VaultRuntimeTest {
    private static WebView findWeb(View v) {
        if (v instanceof WebView) return (WebView) v;
        if (v instanceof ViewGroup) {
            ViewGroup g = (ViewGroup) v;
            for (int i=0; i<g.getChildCount(); i++) {
                WebView found=findWeb(g.getChildAt(i));
                if (found!=null) return found;
            }
        }
        return null;
    }
    private static String evaluate(ActivityScenario<MainActivity> scenario,String js) throws Exception {
        CountDownLatch done=new CountDownLatch(1);
        AtomicReference<String> result=new AtomicReference<>();
        scenario.onActivity(a->{
            WebView web=findWeb(a.getWindow().getDecorView());
            assertNotNull(web);
            web.evaluateJavascript(js,value->{result.set(value);done.countDown();});
        });
        assertTrue("WebView evaluation timed out",done.await(15,TimeUnit.SECONDS));
        return result.get();
    }
    private static void awaitTrue(ActivityScenario<MainActivity> scenario,String js) throws Exception {
        long deadline=android.os.SystemClock.elapsedRealtime()+45000;
        do {
            if ("true".equals(evaluate(scenario,js))) return;
            Thread.sleep(200);
        } while (android.os.SystemClock.elapsedRealtime()<deadline);
        fail("Expected synthetic vault state did not appear");
    }
    @Test public void encryptedPersistenceAndBackgroundLock() throws Exception {
        try (ActivityScenario<MainActivity> scenario=ActivityScenario.launch(MainActivity.class)) {
            scenario.onActivity(a->{
                assertTrue((a.getWindow().getAttributes().flags&WindowManager.LayoutParams.FLAG_SECURE)!=0);
                WebView web=findWeb(a.getWindow().getDecorView());
                assertNotNull(web);
                assertFalse(web.getSettings().getAllowFileAccess());
                assertFalse(web.getSettings().getAllowContentAccess());
                assertEquals(android.webkit.WebSettings.MIXED_CONTENT_NEVER_ALLOW,web.getSettings().getMixedContentMode());
            });
            awaitTrue(scenario,"document.getElementById('unlockBtn')!==null && !document.getElementById('unlockBtn').disabled && typeof PassSphereAndroid==='object'");
            assertEquals("true",evaluate(scenario,"localStorage.getItem('passsphere.v1.encrypted')===null"));
            evaluate(scenario,"document.getElementById('master').value='synthetic-android-runtime-only';document.getElementById('confirm').value='synthetic-android-runtime-only';document.getElementById('unlockBtn').click();true");
            awaitTrue(scenario,"document.getElementById('status').textContent==='Unlocked'");
            evaluate(scenario,"document.getElementById('addBtn').click();document.getElementById('title').value='Synthetic Android';document.getElementById('password').value='synthetic-entry-only';document.querySelector('#entryForm button[type=submit]').click();true");
            awaitTrue(scenario,"document.getElementById('entries').textContent.includes('Synthetic Android')");
            assertEquals("true",evaluate(scenario,"(()=>{const raw=localStorage.getItem('passsphere.v1.encrypted');return !!raw&&JSON.parse(raw).version===2&&!raw.includes('synthetic-entry-only')&&!raw.includes('Synthetic Android')})()"));
            scenario.moveToState(Lifecycle.State.CREATED);
            scenario.moveToState(Lifecycle.State.RESUMED);
            awaitTrue(scenario,"document.getElementById('status').textContent==='Locked' && document.getElementById('entries').textContent==='' && document.getElementById('password').value===''");
            evaluate(scenario,"document.getElementById('master').value='synthetic-android-runtime-only';document.getElementById('unlockBtn').click();true");
            awaitTrue(scenario,"document.getElementById('entries').textContent.includes('Synthetic Android')");
            evaluate(scenario,"document.getElementById('lockBtn').click();true");
            awaitTrue(scenario,"document.getElementById('status').textContent==='Locked'");
        }
    }
}
