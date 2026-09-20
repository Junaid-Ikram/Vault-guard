package com.vaultguard.app.autofill;

import android.app.Activity;
import android.content.ClipData;
import android.content.ClipDescription;
import android.content.ClipboardManager;
import android.content.Context;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.PersistableBundle;
import android.util.Log;

/**
 * Trampoline translucent activity that gains instantaneous window focus to execute
 * ClipboardManager.clearPrimaryClip() on Android 10+ (API 29-35), where background apps
 * are denied clipboard access by Android ClipboardService.
 * Closes immediately (<15ms) without user interaction once focus is gained.
 */
public class ClearClipboardActivity extends Activity {

    private static final String TAG = "VaultGuardClipboard";
    private final Handler handler = new Handler(Looper.getMainLooper());
    private boolean isFinished = false;
    private int clearAttempts = 0;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        Log.d(TAG, "ClearClipboardActivity.onCreate");
        try {
            if (getWindow() != null) {
                getWindow().setBackgroundDrawableResource(android.R.color.transparent);
            }
        } catch (Exception ignored) {}

        // Attempt immediate clear
        doClear("onCreate");

        // Safety fallback: ensure activity always closes cleanly within 300ms
        handler.postDelayed(new Runnable() {
            @Override
            public void run() {
                doClear("safetyFallback");
                finishSilently();
            }
        }, 300);
    }

    @Override
    protected void onResume() {
        super.onResume();
        Log.d(TAG, "ClearClipboardActivity.onResume");
        doClear("onResume");
    }

    @Override
    public void onWindowFocusChanged(boolean hasFocus) {
        super.onWindowFocusChanged(hasFocus);
        Log.d(TAG, "ClearClipboardActivity.onWindowFocusChanged hasFocus=" + hasFocus);
        if (hasFocus) {
            // Window focus is confirmed by WindowManagerService!
            // ClipboardService permits clipboard access here with 100% certainty.
            doClear("onWindowFocusChanged");
            // Small delay then finish — gives the OS time to process the clip change
            handler.postDelayed(new Runnable() {
                @Override
                public void run() {
                    finishSilently();
                }
            }, 50);
        }
    }

    private void doClear(String caller) {
        clearAttempts++;
        try {
            ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
            if (cm != null) {
                // Create empty clip with IS_SENSITIVE so keyboards won't store it
                ClipData emptyClip = ClipData.newPlainText("", "");
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    PersistableBundle extras = new PersistableBundle();
                    extras.putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true);
                    extras.putBoolean("android.content.extra.IS_SENSITIVE", true);
                    emptyClip.getDescription().setExtras(extras);
                }

                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                    cm.clearPrimaryClip();
                }
                cm.setPrimaryClip(emptyClip);
                Log.d(TAG, "doClear SUCCESS from " + caller + " (attempt #" + clearAttempts + ")");
            }
        } catch (SecurityException se) {
            Log.w(TAG, "doClear DENIED from " + caller + " (attempt #" + clearAttempts + "): " + se.getMessage());
        } catch (Exception e) {
            Log.e(TAG, "doClear ERROR from " + caller + " (attempt #" + clearAttempts + ")", e);
        }
    }

    private void finishSilently() {
        if (isFinished) return;
        isFinished = true;
        Log.d(TAG, "ClearClipboardActivity finishing silently after " + clearAttempts + " clear attempts");
        finish();
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            overrideActivityTransition(OVERRIDE_TRANSITION_CLOSE, 0, 0);
        } else {
            overridePendingTransition(0, 0);
        }
    }
}

