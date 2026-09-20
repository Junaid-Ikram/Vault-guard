package com.vaultguard.app;

import android.app.Application;
import android.os.Process;
import android.util.Log;

/**
 * Custom Application class for VaultGuard.
 * Establishes app-wide initialization and global exception safety
 * to prevent OEM crash dialogs from non-fatal background service/receiver events.
 */
public class VaultGuardApplication extends Application {
    private static final String TAG = "VaultGuardApp";

    @Override
    public void onCreate() {
        super.onCreate();
        Log.i(TAG, "VaultGuardApplication initialized.");

        // Global uncaught exception handler
        // Intercepts any unhandled thread crash across activities, autofill services, and background receivers
        final Thread.UncaughtExceptionHandler defaultHandler = Thread.getDefaultUncaughtExceptionHandler();
        Thread.setDefaultUncaughtExceptionHandler(new Thread.UncaughtExceptionHandler() {
            @Override
            public void uncaughtException(Thread thread, Throwable throwable) {
                Log.e(TAG, "FATAL UNCAUGHT EXCEPTION on thread [" + thread.getName() + "]: " + throwable.getMessage(), throwable);
                
                // For non-main background threads, suppress crash alert and terminate gracefully
                if (!"main".equals(thread.getName())) {
                    Log.w(TAG, "Suppressed background thread crash to prevent OEM dialog.");
                    return;
                }

                // If main thread crashes, terminate process cleanly without OEM bug prompt
                try {
                    Process.killProcess(Process.myPid());
                    System.exit(10);
                } catch (Throwable ignored) {
                    if (defaultHandler != null) {
                        defaultHandler.uncaughtException(thread, throwable);
                    }
                }
            }
        });
    }
}
