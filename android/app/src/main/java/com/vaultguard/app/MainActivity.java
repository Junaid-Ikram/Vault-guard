package com.vaultguard.app;

import android.os.Bundle;
import android.util.Log;
import com.getcapacitor.BridgeActivity;
import com.vaultguard.app.autofill.VaultGuardAutofillPlugin;

public class MainActivity extends BridgeActivity {
    @Override
    public void onCreate(Bundle savedInstanceState) {
        registerPlugin(VaultGuardAutofillPlugin.class);

        // Prevent OEM crash dialogs from non-fatal background tasks
        Thread.setDefaultUncaughtExceptionHandler((thread, throwable) -> {
            Log.e("VaultGuard", "Caught unhandled exception on thread " + thread.getName(), throwable);
        });

        super.onCreate(savedInstanceState);
    }
}
