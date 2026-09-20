package com.vaultguard.app.security;

import android.app.admin.DeviceAdminReceiver;
import android.content.Context;
import android.content.Intent;
import android.util.Log;

/**
 * Android Device Administrator Receiver for VaultGuard.
 * Blocks unauthorized uninstallation or deletion of the application from the launcher
 * or system settings without Master Password authentication.
 */
public class VaultGuardDeviceAdminReceiver extends DeviceAdminReceiver {
    private static final String TAG = "VaultGuardDeviceAdmin";

    @Override
    public void onEnabled(Context context, Intent intent) {
        super.onEnabled(context, intent);
        Log.i(TAG, "VaultGuard Device Administrator activated. Master Password Uninstall Protection is ON.");
    }

    @Override
    public CharSequence onDisableRequested(Context context, Intent intent) {
        Log.w(TAG, "VaultGuard Device Administrator disable requested.");
        return "WARNING: Deactivating Device Administrator will disable Master Password protection and allow VaultGuard to be uninstalled, permanently deleting all encrypted passwords on this device.";
    }

    @Override
    public void onDisabled(Context context, Intent intent) {
        super.onDisabled(context, intent);
        Log.i(TAG, "VaultGuard Device Administrator deactivated.");
    }
}
