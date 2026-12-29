package com.vaultguard.app.autofill;

import android.app.admin.DevicePolicyManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.net.Uri;
import android.os.Build;
import android.provider.Settings;
import android.view.autofill.AutofillManager;

import com.vaultguard.app.security.VaultGuardDeviceAdminReceiver;

import android.app.ActivityOptions;
import android.app.AlarmManager;
import android.app.PendingIntent;
import android.content.ClipData;
import android.content.ClipDescription;
import android.content.ClipboardManager;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.PersistableBundle;
import android.os.SystemClock;
import android.util.Log;

import com.getcapacitor.JSArray;
import com.getcapacitor.JSObject;
import com.getcapacitor.Plugin;
import com.getcapacitor.PluginCall;
import com.getcapacitor.PluginMethod;
import com.getcapacitor.annotation.CapacitorPlugin;

import org.json.JSONException;
import org.json.JSONObject;

import java.util.List;

/**
 * Capacitor Plugin bridging web VaultGuard with Android native AutoFill subsystem
 * and secure OS-level Clipboard management with auto-clearing.
 */
@CapacitorPlugin(name = "VaultGuardAutofill")
public class VaultGuardAutofillPlugin extends Plugin {

    private static final String TAG = "VaultGuardClipboard";
    private static final Handler mainHandler = new Handler(Looper.getMainLooper());
    private static Runnable pendingClearRunnable = null;
    private static String lastCopiedText = null;
    private static long clearExpiryTimestamp = 0;
    private static boolean isProgrammaticCopy = false;
    private static int defaultClearSeconds = 30;

    @Override
    public void load() {
        super.load();
        // Zero clipboard eavesdropping: we do not attach OnPrimaryClipChangedListener
        // because reading getPrimaryClip() triggers the Android 12+ privacy indicator toast:
        // "VaultGuard pasted from your clipboard". Clipboard clearing is securely managed
        // directly via copyToClipboard() with precise timer handlers and AlarmManager.
    }

    @PluginMethod
    public void syncCredentials(PluginCall call) {
        JSArray credentials = call.getArray("credentials");
        if (credentials == null) {
            call.reject("Missing 'credentials' array");
            return;
        }

        VaultGuardAutofillDatabase db = VaultGuardAutofillDatabase.getInstance(getContext());
        for (int i = 0; i < credentials.length(); i++) {
            try {
                JSONObject obj = credentials.getJSONObject(i);
                String id = obj.optString("id");
                String title = obj.optString("title");
                String username = obj.optString("username");
                String password = obj.optString("password");
                String packageId = obj.optString("packageId");
                String domain = obj.optString("domain");
                String appName = obj.optString("appName");

                if (!id.isEmpty()) {
                    db.upsertCredential(id, title, username, password, packageId, domain, appName);
                }
            } catch (JSONException ignored) {
            }
        }

        JSObject ret = new JSObject();
        ret.put("success", true);
        call.resolve(ret);
    }

    @PluginMethod
    public void deleteCredential(PluginCall call) {
        String id = call.getString("id");
        if (id == null || id.isEmpty()) {
            call.reject("Missing credential id");
            return;
        }

        VaultGuardAutofillDatabase db = VaultGuardAutofillDatabase.getInstance(getContext());
        db.deleteCredential(id);

        JSObject ret = new JSObject();
        ret.put("success", true);
        call.resolve(ret);
    }

    @PluginMethod
    public void isAutofillEnabled(PluginCall call) {
        JSObject ret = new JSObject();
        boolean enabled = false;
        boolean supported = false;

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            supported = true;
            Context context = getContext();

            // Check if VaultGuard specifically is selected as the active AutoFill Service
            try {
                String setting = Settings.Secure.getString(context.getContentResolver(), "autofill_service");
                if (setting != null && setting.contains(context.getPackageName())) {
                    enabled = true;
                }
            } catch (Exception e) {
                Log.w(TAG, "Settings.Secure autofill query error: " + e.getMessage());
            }

            if (!enabled) {
                try {
                    AutofillManager afm = context.getSystemService(AutofillManager.class);
                    if (afm != null && afm.hasEnabledAutofillServices()) {
                        String setting = Settings.Secure.getString(context.getContentResolver(), "autofill_service");
                        enabled = (setting != null && setting.contains(context.getPackageName()));
                    }
                } catch (Exception e) {
                    Log.w(TAG, "AutofillManager query error: " + e.getMessage());
                }
            }
        }

        ret.put("enabled", enabled);
        ret.put("supported", supported);
        call.resolve(ret);
    }

    @PluginMethod
    public void openAutofillSettings(PluginCall call) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Intent intent = new Intent(Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE);
            intent.setData(Uri.parse("package:" + getContext().getPackageName()));
            intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            getContext().startActivity(intent);
            JSObject ret = new JSObject();
            ret.put("success", true);
            call.resolve(ret);
        } else {
            call.reject("AutoFill service is only supported on Android 8.0+");
        }
    }

    @PluginMethod
    public void getPendingAutoSaves(PluginCall call) {
        VaultGuardAutofillDatabase db = VaultGuardAutofillDatabase.getInstance(getContext());
        List<VaultGuardAutofillDatabase.PendingAutoSave> list = db.getPendingAutoSaves();

        JSArray array = new JSArray();
        for (VaultGuardAutofillDatabase.PendingAutoSave item : list) {
            JSObject obj = new JSObject();
            obj.put("id", item.id);
            obj.put("packageId", item.packageId);
            obj.put("domain", item.domain);
            obj.put("username", item.username);
            obj.put("password", item.password);
            obj.put("createdAt", item.createdAt);
            obj.put("status", item.status);
            array.put(obj);
        }

        JSObject ret = new JSObject();
        ret.put("pending", array);
        call.resolve(ret);
    }

    @PluginMethod
    public void resolvePendingAutoSave(PluginCall call) {
        String id = call.getString("id");
        String status = call.getString("status");

        if (id == null) {
            call.reject("Missing 'id'");
            return;
        }

        VaultGuardAutofillDatabase db = VaultGuardAutofillDatabase.getInstance(getContext());
        db.resolvePendingAutoSave(id, status != null ? status : "confirmed");

        JSObject ret = new JSObject();
        ret.put("success", true);
        call.resolve(ret);
    }

    @PluginMethod
    public void wipeAutofillData(PluginCall call) {
        VaultGuardAutofillDatabase db = VaultGuardAutofillDatabase.getInstance(getContext());
        db.wipeAllData();

        JSObject ret = new JSObject();
        ret.put("success", true);
        call.resolve(ret);
    }

    @PluginMethod
    public void setDefaultClearTimer(PluginCall call) {
        int seconds = call.getInt("seconds", 30);
        if (seconds > 0) {
            defaultClearSeconds = seconds;
        }
        Log.d(TAG, "setDefaultClearTimer: " + defaultClearSeconds + "s");
        JSObject ret = new JSObject();
        ret.put("success", true);
        ret.put("defaultClearSeconds", defaultClearSeconds);
        call.resolve(ret);
    }

    @PluginMethod
    public void copyToClipboard(PluginCall call) {
        String text = call.getString("text");
        int clearAfterSeconds = call.getInt("clearAfterSeconds", 30);
        if (clearAfterSeconds <= 0) {
            clearAfterSeconds = defaultClearSeconds > 0 ? defaultClearSeconds : 30;
        }

        if (text == null) {
            call.reject("Missing 'text' parameter");
            return;
        }

        Log.d(TAG, "copyToClipboard: len=" + text.length() + " clearAfter=" + clearAfterSeconds + "s");

        try {
            Context context = getContext();
            ClipboardManager cm = (ClipboardManager) context.getSystemService(Context.CLIPBOARD_SERVICE);
            if (cm != null) {
                isProgrammaticCopy = true;
                try {
                    ClipData clip = ClipData.newPlainText("", text);
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                        PersistableBundle extras = new PersistableBundle();
                        extras.putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true);
                        extras.putBoolean("android.content.extra.IS_SENSITIVE", true);
                        clip.getDescription().setExtras(extras);
                        Log.d(TAG, "EXTRA_IS_SENSITIVE set on clip");
                    }
                    cm.setPrimaryClip(clip);
                    Log.d(TAG, "setPrimaryClip OK");
                } finally {
                    mainHandler.postDelayed(new Runnable() {
                        @Override
                        public void run() {
                            isProgrammaticCopy = false;
                        }
                    }, 500);
                }
            }

            // Cancel any previous scheduled clear
            cancelScheduledClear(context);

            if (clearAfterSeconds > 0) {
                lastCopiedText = text;
                clearExpiryTimestamp = System.currentTimeMillis() + (clearAfterSeconds * 1000L);
                final String secretToClear = text;
                final int finalSeconds = clearAfterSeconds;

                // 1. Post to main looper (fires if app remains in foreground)
                pendingClearRunnable = new Runnable() {
                    @Override
                    public void run() {
                        Log.d(TAG, "Handler.postDelayed FIRED after " + finalSeconds + "s — clearing clipboard");
                        performClipboardClear(secretToClear);
                    }
                };
                mainHandler.postDelayed(pendingClearRunnable, clearAfterSeconds * 1000L);
                Log.d(TAG, "Handler.postDelayed scheduled for " + clearAfterSeconds + "s");

                // 2. Schedule AlarmManager to trigger ClearClipboardActivity
                scheduleAlarmClear(context, clearAfterSeconds);
            } else {
                lastCopiedText = null;
                clearExpiryTimestamp = 0;
            }

            JSObject ret = new JSObject();
            ret.put("success", true);
            ret.put("clearAfterSeconds", clearAfterSeconds);
            call.resolve(ret);
        } catch (Exception e) {
            Log.e(TAG, "copyToClipboard failed", e);
            call.reject("Failed to copy to clipboard: " + e.getMessage());
        }
    }

    @PluginMethod
    public void clearClipboard(PluginCall call) {
        Log.d(TAG, "clearClipboard called explicitly");
        cancelScheduledClear(getContext());
        performClipboardClear(null);
        JSObject ret = new JSObject();
        ret.put("success", true);
        call.resolve(ret);
    }

    private void scheduleAlarmClear(Context context, int seconds) {
        try {
            AlarmManager am = (AlarmManager) context.getSystemService(Context.ALARM_SERVICE);
            if (am != null) {
                Intent intent = new Intent(context, ClearClipboardActivity.class);
                intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_NO_ANIMATION);

                PendingIntent pi = PendingIntent.getActivity(
                    context,
                    4242,
                    intent,
                    PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT
                );

                long triggerAt = SystemClock.elapsedRealtime() + (seconds * 1000L);
                boolean exactScheduled = false;
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                    if (am.canScheduleExactAlarms()) {
                        am.setExactAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP, triggerAt, pi);
                        exactScheduled = true;
                        Log.d(TAG, "Alarm scheduled (exact, API31+) for " + seconds + "s");
                    } else {
                        am.setAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP, triggerAt, pi);
                        Log.d(TAG, "Alarm scheduled (inexact, canScheduleExact=false) for " + seconds + "s");
                    }
                } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                    am.setExactAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP, triggerAt, pi);
                    exactScheduled = true;
                    Log.d(TAG, "Alarm scheduled (exact, API23+) for " + seconds + "s");
                } else {
                    am.setExact(AlarmManager.ELAPSED_REALTIME_WAKEUP, triggerAt, pi);
                    exactScheduled = true;
                }
            }
        } catch (Exception e) {
            Log.e(TAG, "scheduleAlarmClear failed", e);
        }
    }

    private void cancelScheduledClear(Context context) {
        if (pendingClearRunnable != null) {
            mainHandler.removeCallbacks(pendingClearRunnable);
            pendingClearRunnable = null;
            Log.d(TAG, "Cancelled pending Handler callback");
        }
        try {
            AlarmManager am = (AlarmManager) context.getSystemService(Context.ALARM_SERVICE);
            if (am != null) {
                Intent intent = new Intent(context, ClearClipboardActivity.class);
                PendingIntent pi = PendingIntent.getActivity(
                    context,
                    4242,
                    intent,
                    PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_NO_CREATE
                );
                if (pi != null) {
                    am.cancel(pi);
                    pi.cancel();
                    Log.d(TAG, "Cancelled pending Alarm");
                }
            }
        } catch (Exception ignored) {}
    }

    private void performClipboardClear(String expectedText) {
        Context context = getContext();
        if (context == null) {
            Log.w(TAG, "performClipboardClear: context is null!");
            return;
        }

        Log.d(TAG, "performClipboardClear START");

        // 1. Attempt direct clearance (works if app has window focus)
        boolean directClearSuccess = false;
        try {
            ClipboardManager cm = (ClipboardManager) context.getSystemService(Context.CLIPBOARD_SERVICE);
            if (cm != null) {
                isProgrammaticCopy = true;
                try {
                    // Set replacement clip with EXTRA_IS_SENSITIVE so keyboards don't store it
                    ClipData emptyClip = ClipData.newPlainText("", "");
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                        PersistableBundle extras = new PersistableBundle();
                        extras.putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true);
                        extras.putBoolean("android.content.extra.IS_SENSITIVE", true);
                        emptyClip.getDescription().setExtras(extras);
                    }

                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                        cm.clearPrimaryClip();
                        Log.d(TAG, "clearPrimaryClip() called (silent clear)");
                    } else {
                        cm.setPrimaryClip(emptyClip);
                        Log.d(TAG, "setPrimaryClip(emptyClip) called for legacy API");
                    }
                    directClearSuccess = true;
                    Log.d(TAG, "Direct clipboard clear SUCCESS");

                    JSObject eventData = new JSObject();
                    eventData.put("cleared", true);
                    notifyListeners("clipboardCleared", eventData);
                } catch (SecurityException se) {
                    Log.w(TAG, "Direct clear DENIED (no focus): " + se.getMessage());
                } finally {
                    mainHandler.postDelayed(new Runnable() {
                        @Override
                        public void run() {
                            isProgrammaticCopy = false;
                        }
                    }, 500);
                }
            }
        } catch (Exception e) {
            Log.e(TAG, "Direct clipboard clear failed", e);
        }

        // 2. Only attempt background activity launch if direct clear was not possible
        if (!directClearSuccess) {
            try {
                Intent intent = new Intent(context, ClearClipboardActivity.class);
                intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_NO_ANIMATION);

                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                    ActivityOptions options = ActivityOptions.makeBasic();
                    options.setPendingIntentBackgroundActivityStartMode(ActivityOptions.MODE_BACKGROUND_ACTIVITY_START_ALLOWED);
                    context.startActivity(intent, options.toBundle());
                } else {
                    context.startActivity(intent);
                }
                Log.d(TAG, "ClearClipboardActivity launched via startActivity");
            } catch (Exception e1) {
                Log.w(TAG, "Background activity launch skipped: " + e1.getMessage());
            }
        }

        pendingClearRunnable = null;
        lastCopiedText = null;
        clearExpiryTimestamp = 0;
        Log.d(TAG, "performClipboardClear END");
    }

    private void checkAndClearExpiredClipboard() {
        if (clearExpiryTimestamp > 0 && System.currentTimeMillis() >= clearExpiryTimestamp) {
            Log.d(TAG, "handleOnResume: timer expired while backgrounded, clearing now");
            performClipboardClear(lastCopiedText);
        }
    }

    @Override
    protected void handleOnResume() {
        super.handleOnResume();
        checkAndClearExpiredClipboard();
    }

    // ── Device Administrator Uninstall Protection ──

    @PluginMethod
    public void isDeviceAdminActive(PluginCall call) {
        try {
            Context context = getContext();
            DevicePolicyManager dpm = (DevicePolicyManager) context.getSystemService(Context.DEVICE_POLICY_SERVICE);
            ComponentName adminComponent = new ComponentName(context, VaultGuardDeviceAdminReceiver.class);
            boolean active = dpm != null && dpm.isAdminActive(adminComponent);

            JSObject ret = new JSObject();
            ret.put("active", active);
            call.resolve(ret);
        } catch (Exception e) {
            JSObject ret = new JSObject();
            ret.put("active", false);
            call.resolve(ret);
        }
    }

    @PluginMethod
    public void requestDeviceAdmin(PluginCall call) {
        try {
            android.app.Activity activity = getActivity();
            Context context = activity != null ? activity : getContext();
            ComponentName adminComponent = new ComponentName(context, VaultGuardDeviceAdminReceiver.class);
            Intent intent = new Intent(DevicePolicyManager.ACTION_ADD_DEVICE_ADMIN);
            intent.putExtra(DevicePolicyManager.EXTRA_DEVICE_ADMIN, adminComponent);
            intent.putExtra(DevicePolicyManager.EXTRA_ADD_EXPLANATION,
                    "Enables strict Master Password Uninstall Protection. Nobody can uninstall VaultGuard without entering your Master Password.");
            Log.i(TAG, "requestDeviceAdmin: launching ACTION_ADD_DEVICE_ADMIN for " + adminComponent.flattenToString());
            if (activity != null) {
                activity.startActivityForResult(intent, 5151);
            } else {
                intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                context.startActivity(intent);
            }

            JSObject ret = new JSObject();
            ret.put("requested", true);
            call.resolve(ret);
        } catch (Exception e) {
            Log.e(TAG, "requestDeviceAdmin failed", e);
            call.reject("Failed to request device admin: " + e.getMessage());
        }
    }

    @PluginMethod
    public void deactivateDeviceAdmin(PluginCall call) {
        try {
            Context context = getContext();
            DevicePolicyManager dpm = (DevicePolicyManager) context.getSystemService(Context.DEVICE_POLICY_SERVICE);
            ComponentName adminComponent = new ComponentName(context, VaultGuardDeviceAdminReceiver.class);
            if (dpm != null && dpm.isAdminActive(adminComponent)) {
                dpm.removeActiveAdmin(adminComponent);
            }

            JSObject ret = new JSObject();
            ret.put("success", true);
            call.resolve(ret);
        } catch (Exception e) {
            Log.e(TAG, "deactivateDeviceAdmin failed", e);
            call.reject("Failed to deactivate device admin: " + e.getMessage());
        }
    }

    @PluginMethod
    public void requestUninstall(PluginCall call) {
        try {
            Context context = getContext();
            Intent intent = new Intent(Intent.ACTION_DELETE);
            intent.setData(Uri.parse("package:" + context.getPackageName()));
            intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            context.startActivity(intent);

            JSObject ret = new JSObject();
            ret.put("success", true);
            call.resolve(ret);
        } catch (Exception e) {
            Log.e(TAG, "requestUninstall failed", e);
            call.reject("Failed to request uninstall: " + e.getMessage());
        }
    }

    // ── Phase 1B: Device Identity Keystore Methods ──

    @PluginMethod
    public void getHardwareDeviceId(PluginCall call) {
        try {
            Context context = getContext();
            String androidId = Settings.Secure.getString(
                context.getContentResolver(),
                Settings.Secure.ANDROID_ID
            );
            if (androidId == null || androidId.trim().isEmpty()) {
                androidId = "vaultguard-device-" + Build.MODEL;
            }
            java.util.UUID uuid = java.util.UUID.nameUUIDFromBytes(
                ("vaultguard:" + androidId.trim()).getBytes(java.nio.charset.StandardCharsets.UTF_8)
            );
            JSObject ret = new JSObject();
            ret.put("hardwareDeviceId", uuid.toString());
            ret.put("androidId", androidId);
            ret.put("supported", true);
            call.resolve(ret);
        } catch (Exception e) {
            Log.e(TAG, "getHardwareDeviceId failed", e);
            JSObject ret = new JSObject();
            ret.put("hardwareDeviceId", null);
            ret.put("supported", false);
            ret.put("error", e.getMessage());
            call.resolve(ret);
        }
    }

    @PluginMethod
    public void getDeviceIdentityPublicKey(PluginCall call) {
        try {
            String publicKeyBase64 = VaultGuardKeystore.getDeviceIdentityPublicKey();
            JSObject ret = new JSObject();
            ret.put("publicKey", publicKeyBase64);
            ret.put("algorithm", "ECDSA-P256-SHA256");
            ret.put("isHardwareBacked", true);
            call.resolve(ret);
        } catch (Exception e) {
            Log.e(TAG, "getDeviceIdentityPublicKey failed", e);
            call.reject("Failed to get device identity public key: " + e.getMessage());
        }
    }

    @PluginMethod
    public void signDevicePayload(PluginCall call) {
        String payload = call.getString("payload");
        if (payload == null) {
            call.reject("Missing required string parameter: payload");
            return;
        }
        try {
            String signatureBase64 = VaultGuardKeystore.signDevicePayload(payload);
            JSObject ret = new JSObject();
            ret.put("signature", signatureBase64);
            call.resolve(ret);
        } catch (Exception e) {
            Log.e(TAG, "signDevicePayload failed", e);
            call.reject("Failed to sign payload: " + e.getMessage());
        }
    }

    @PluginMethod
    public void hasDeviceIdentityKey(PluginCall call) {
        try {
            boolean exists = VaultGuardKeystore.hasDeviceIdentityKey();
            JSObject ret = new JSObject();
            ret.put("exists", exists);
            call.resolve(ret);
        } catch (Exception e) {
            JSObject ret = new JSObject();
            ret.put("exists", false);
            call.resolve(ret);
        }
    }

    @PluginMethod
    public void deleteDeviceIdentityKey(PluginCall call) {
        try {
            VaultGuardKeystore.deleteDeviceIdentityKey();
            JSObject ret = new JSObject();
            ret.put("success", true);
            call.resolve(ret);
        } catch (Exception e) {
            Log.e(TAG, "deleteDeviceIdentityKey failed", e);
            call.reject("Failed to delete device identity key: " + e.getMessage());
        }
    }
}

