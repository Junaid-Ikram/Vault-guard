package com.vaultguard.app.autofill;

import android.app.assist.AssistStructure;
import android.content.IntentSender;
import android.os.Build;
import android.os.CancellationSignal;
import android.service.autofill.AutofillService;
import android.service.autofill.Dataset;
import android.service.autofill.FillCallback;
import android.service.autofill.FillContext;
import android.service.autofill.FillRequest;
import android.service.autofill.FillResponse;
import android.service.autofill.SaveCallback;
import android.service.autofill.SaveInfo;
import android.service.autofill.SaveRequest;
import android.text.InputType;
import android.view.View;
import android.view.autofill.AutofillId;
import android.view.autofill.AutofillValue;
import android.widget.RemoteViews;

import androidx.annotation.RequiresApi;

import com.vaultguard.app.R;

import java.util.ArrayList;
import java.util.List;

/**
 * Android AutofillService implementation for VaultGuard.
 * Provides autofill suggestions and captures new credentials via Android AutoSave framework.
 */
@RequiresApi(api = Build.VERSION_CODES.O)
public class VaultGuardAutofillService extends AutofillService {

    private static class FormFields {
        AutofillId usernameId;
        AutofillId passwordId;
        String usernameValue;
        String passwordValue;
        String webDomain;

        AutofillId explicitUsernameId;
        String explicitUsernameValue;
        AutofillId fallbackUsernameId;
        String fallbackUsernameValue;
        boolean hasExplicitSingleFieldLogin;
    }

    private static boolean isAntiLoginField(int inputType, String hint, String idEntry, String contentDesc, String className) {
        // 1. Multi-line inputs are NEVER login fields (comments, posts, messages, notes, bios)
        int classType = inputType & InputType.TYPE_MASK_CLASS;
        if (classType == InputType.TYPE_CLASS_TEXT) {
            if ((inputType & InputType.TYPE_TEXT_FLAG_MULTI_LINE) != 0 ||
                (inputType & InputType.TYPE_TEXT_FLAG_IME_MULTI_LINE) != 0) {
                return true;
            }
            int variation = inputType & InputType.TYPE_MASK_VARIATION;
            if (variation == InputType.TYPE_TEXT_VARIATION_SHORT_MESSAGE ||
                variation == InputType.TYPE_TEXT_VARIATION_LONG_MESSAGE ||
                variation == InputType.TYPE_TEXT_VARIATION_FILTER ||
                variation == InputType.TYPE_TEXT_VARIATION_POSTAL_ADDRESS) {
                return true;
            }
        }

        // 2. Anti-login semantic keywords in hint, view ID, or contentDescription
        String combined = (hint + " " + idEntry + " " + contentDesc).toLowerCase();
        String[] antiKeywords = {
            "comment", "reply", "message", "chat", "post", "feed", "tweet",
            "status", "caption", "share", "composer", "content", "body",
            "note", "title", "subject", "search", "find", "query", "ask",
            "write", "say_something", "feedback", "review", "bio", "about",
            "description", "prompt", "filter", "tag", "headline", "address",
            "city", "state", "zip", "country", "location", "topic", "whats on your mind",
            "add a comment", "leave a comment", "type a message", "write a reply"
        };
        for (String kw : antiKeywords) {
            if (combined.contains(kw)) {
                return true;
            }
        }

        return false;
    }

    private static boolean isExplicitLoginIdentifier(String[] autofillHints, int inputType, String hint, String idEntry, String contentDesc) {
        // 1. Explicit Android Autofill Hints
        if (autofillHints != null) {
            for (String h : autofillHints) {
                if (View.AUTOFILL_HINT_USERNAME.equalsIgnoreCase(h) ||
                    View.AUTOFILL_HINT_EMAIL_ADDRESS.equalsIgnoreCase(h) ||
                    View.AUTOFILL_HINT_PHONE.equalsIgnoreCase(h) ||
                    "username".equalsIgnoreCase(h) ||
                    "emailAddress".equalsIgnoreCase(h) ||
                    "phone".equalsIgnoreCase(h)) {
                    return true;
                }
            }
        }

        // 2. Explicit Text Variations
        int classType = inputType & InputType.TYPE_MASK_CLASS;
        int variation = inputType & InputType.TYPE_MASK_VARIATION;
        if (classType == InputType.TYPE_CLASS_TEXT) {
            if (variation == InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS ||
                variation == InputType.TYPE_TEXT_VARIATION_WEB_EMAIL_ADDRESS) {
                return true;
            }
        }

        // 3. Explicit keywords in hint, view ID, or contentDescription
        String combined = (hint + " " + idEntry + " " + contentDesc).toLowerCase();
        
        // Exact combinations common across login screens
        if (combined.contains("email or phone") ||
            combined.contains("phone, email or username") ||
            combined.contains("username or email") ||
            combined.contains("phone or email") ||
            combined.contains("email / phone") ||
            combined.contains("username / email")) {
            return true;
        }

        // Specific login keywords
        if (combined.contains("username") ||
            combined.contains("user_name") ||
            combined.contains("user_id") ||
            combined.contains("login_id") ||
            combined.contains("sign in") ||
            combined.contains("signin") ||
            combined.contains("sign_in") ||
            combined.contains("log in") ||
            combined.contains("login") ||
            combined.contains("user id") ||
            combined.contains("member id") ||
            combined.contains("identifier")) {
            return true;
        }

        // Email field keyword (avoid false positives with email subjects/notes)
        if (combined.contains("email") && !combined.contains("subject") && !combined.contains("body")) {
            return true;
        }

        return false;
    }

    private static boolean isContentActivity(AssistStructure structure) {
        if (structure == null || structure.getActivityComponent() == null) return false;
        String activityClass = structure.getActivityComponent().getClassName().toLowerCase();
        
        // If the activity explicitly mentions authentication / login / registration / credentials, it is NOT a content activity
        if (activityClass.contains("login") ||
            activityClass.contains("signin") ||
            activityClass.contains("sign_in") ||
            activityClass.contains("auth") ||
            activityClass.contains("signup") ||
            activityClass.contains("sign_up") ||
            activityClass.contains("register") ||
            activityClass.contains("credential") ||
            activityClass.contains("oauth") ||
            activityClass.contains("welcome") ||
            activityClass.contains("onboarding")) {
            return false;
        }

        // Known content/feed/chat/social activities where text inputs are comments/messages/posts
        if (activityClass.contains("feed") ||
            activityClass.contains("comment") ||
            activityClass.contains("postdetail") ||
            activityClass.contains("post_detail") ||
            activityClass.contains("chat") ||
            activityClass.contains("conversation") ||
            activityClass.contains("message") ||
            activityClass.contains("timeline") ||
            activityClass.contains("compose") ||
            activityClass.contains("editor") ||
            activityClass.contains("status") ||
            activityClass.contains("homeactivity") ||
            activityClass.contains("searchactivity")) {
            return true;
        }

        return false;
    }

    @Override
    public void onConnected() {
        super.onConnected();
    }

    @Override
    public void onDisconnected() {
        super.onDisconnected();
    }

    private boolean isExcludedPackage(String packageName) {
        if (packageName == null || packageName.isEmpty()) return true;
        String pkg = packageName.toLowerCase();

        // 1. VaultGuard itself
        if (getPackageName().equalsIgnoreCase(packageName)) return true;

        // 2. Universal Android OEM system tokens (Google Pixel, Samsung, Tecno, Infinix, Xiaomi, Oppo, Vivo, Motorola, Huawei, etc.)
        if (pkg.contains("systemui")) return true; // System UI, Lockscreen, Navigation, Status bar
        if (pkg.contains("settings")) return true; // Settings, Lock PIN / Pattern / Password setup
        if (pkg.contains("keyguard")) return true; // Lockscreen keyguard
        if (pkg.contains("lockscreen") || pkg.contains("screenlock") || pkg.contains("lockstar")) return true; // OEM custom lockscreens
        if (pkg.contains("biometric")) return true; // Biometric auth prompts / enrollment
        if (pkg.contains("setupwizard") || pkg.contains("provision")) return true; // Initial device provisioning / setup
        if (pkg.contains("packageinstaller") || pkg.contains("permissioncontroller")) return true; // App installation / permission dialogs
        if (pkg.contains("authenticator2")) return true; // 2FA authentication screens

        // 3. Keyboards / Input Method Editors (IMEs) - never autofill inside keyboard views
        if (pkg.contains("honeyboard")) return true; // Samsung Keyboard
        if (pkg.contains("inputmethod")) return true; // Gboard, SwiftKey, etc.
        if (pkg.contains("ime")) return true;

        // 4. Voice Assistants, AI Chatbots, Quick Search overlays (Gemini, Google Assistant)
        if (pkg.contains("quicksearchbox")) return true; // Google app / Gemini Assistant
        if (pkg.contains("bard")) return true; // Gemini
        if (pkg.contains("bixby")) return true; // Samsung Bixby

        // 5. Core Android OS Framework (only exclude low-level internal services, NOT Google Account Sign-In)
        if (pkg.equals("android") || pkg.startsWith("android.") || pkg.startsWith("com.android.internal")) return true;

        return false;
    }

    @Override
    public void onFillRequest(FillRequest request, CancellationSignal cancellationSignal, FillCallback callback) {
        try {
            if (request == null) {
                callback.onSuccess(null);
                return;
            }

            List<FillContext> contexts = request.getFillContexts();
            if (contexts == null || contexts.isEmpty()) {
                callback.onSuccess(null);
                return;
            }

            FillContext latestContext = contexts.get(contexts.size() - 1);
            if (latestContext == null) {
                callback.onSuccess(null);
                return;
            }

            AssistStructure structure = latestContext.getStructure();
            if (structure == null) {
                callback.onSuccess(null);
                return;
            }

            String packageName = null;
            if (structure.getActivityComponent() != null) {
                packageName = structure.getActivityComponent().getPackageName();
            }

            if (packageName == null || packageName.isEmpty()) {
                try {
                    if (structure.getWindowNodeCount() > 0 && structure.getWindowNodeAt(0) != null) {
                        AssistStructure.ViewNode root = structure.getWindowNodeAt(0).getRootViewNode();
                        if (root != null && root.getIdPackage() != null) {
                            packageName = root.getIdPackage();
                        }
                    }
                } catch (Exception ignored) {}
            }

            // Prevent autofilling VaultGuard itself, keyboards, and system lockscreen/settings
            if (packageName == null || isExcludedPackage(packageName)) {
                android.util.Log.d("VaultGuardAutofill", "onFillRequest: package excluded or null: " + packageName);
                callback.onSuccess(null);
                return;
            }

            FormFields fields = new FormFields();
            traverseStructure(structure, fields, false);

            android.util.Log.i("VaultGuardAutofill", "onFillRequest: pkg=" + packageName +
                    ", domain=" + fields.webDomain +
                    ", usernameId=" + fields.usernameId +
                    ", passwordId=" + fields.passwordId +
                    ", explicitSingle=" + fields.hasExplicitSingleFieldLogin);

            if (fields.usernameId == null && fields.passwordId == null) {
                android.util.Log.d("VaultGuardAutofill", "onFillRequest: no username or password fields detected");
                callback.onSuccess(null);
                return;
            }

            // Gate: ONLY trigger on genuine authentication / login screens.
            // Never trigger on social feeds, comment sections, chats, searches, or post creators.
            boolean isAuthScreen = false;
            if (fields.passwordId != null) {
                // 1. Screens with an active password field are always authentication screens
                isAuthScreen = true;
            } else if (fields.usernameId != null && fields.hasExplicitSingleFieldLogin) {
                // 2. Multi-step split-screen login (e.g. Google Sign-In step 1)
                // Disallow if the activity is a content/social activity
                if (!isContentActivity(structure)) {
                    isAuthScreen = true;
                }
            }

            if (!isAuthScreen) {
                android.util.Log.d("VaultGuardAutofill", "onFillRequest: Not an authentication screen (no password field and no explicit login identifier). Suppressing autofill popup.");
                callback.onSuccess(null);
                return;
            }

            VaultGuardAutofillDatabase db = VaultGuardAutofillDatabase.getInstance(this);
            List<VaultGuardAutofillDatabase.CredentialRecord> credentials = db.getCredentialsForApp(packageName, fields.webDomain);

            if (credentials == null || credentials.isEmpty()) {
                android.util.Log.i("VaultGuardAutofill", "onFillRequest: 0 credentials matched for " + packageName);
                // No credentials matched - configure SaveInfo for AutoSave if a password field is present,
                // or delay-save username on step 1 of split-screen logins (Android 12+) so FillContext carries over to step 2
                if (fields.passwordId != null) {
                    try {
                        FillResponse.Builder responseBuilder = new FillResponse.Builder();
                        SaveInfo.Builder saveInfoBuilder = new SaveInfo.Builder(
                                SaveInfo.SAVE_DATA_TYPE_PASSWORD,
                                new AutofillId[]{fields.passwordId}
                        );
                        if (fields.usernameId != null && !fields.usernameId.equals(fields.passwordId)) {
                            saveInfoBuilder.setOptionalIds(new AutofillId[]{fields.usernameId});
                        }
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                            saveInfoBuilder.setFlags(SaveInfo.FLAG_SAVE_ON_ALL_VIEWS_INVISIBLE);
                        }
                        responseBuilder.setSaveInfo(saveInfoBuilder.build());
                        callback.onSuccess(responseBuilder.build());
                        return;
                    } catch (Throwable t) {
                        android.util.Log.w("VaultGuardAutofill", "SaveInfo build failed: " + t.getMessage());
                    }
                } else if (fields.usernameId != null && fields.hasExplicitSingleFieldLogin && Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                    try {
                        FillResponse.Builder responseBuilder = new FillResponse.Builder();
                        SaveInfo saveInfo = new SaveInfo.Builder(
                                SaveInfo.SAVE_DATA_TYPE_USERNAME,
                                new AutofillId[]{fields.usernameId}
                        ).setFlags(SaveInfo.FLAG_DELAY_SAVE).build();
                        responseBuilder.setSaveInfo(saveInfo);
                        callback.onSuccess(responseBuilder.build());
                        return;
                    } catch (Throwable t) {
                        android.util.Log.w("VaultGuardAutofill", "Delayed username SaveInfo failed: " + t.getMessage());
                    }
                }
                callback.onSuccess(null);
                return;
            }

            android.util.Log.i("VaultGuardAutofill", "onFillRequest: " + credentials.size() + " credentials found for " + packageName);
            FillResponse.Builder responseBuilder = new FillResponse.Builder();
            int addedDatasets = 0;
            int requestCode = 1000;

            for (VaultGuardAutofillDatabase.CredentialRecord cred : credentials) {
                try {
                    requestCode++;
                    RemoteViews presentation = new RemoteViews(getPackageName(), R.layout.autofill_dataset_item);
                    String displayTitle = AutofillAuthActivity.formatDomain(cred.domain, cred.title, cred.appName);
                    presentation.setTextViewText(R.id.autofill_title, displayTitle);
                    presentation.setTextViewText(R.id.autofill_subtitle, cred.username != null && !cred.username.isEmpty() ? cred.username : "VaultGuard Account");

                    Dataset.Builder datasetBuilder = new Dataset.Builder();

                    // Enforce Biometric/Device Authentication challenge before releasing credentials
                    IntentSender authIntent = AutofillAuthActivity.createAuthIntentSender(
                            this, cred.id, packageName, fields.webDomain, fields.usernameId, fields.passwordId, requestCode
                    );
                    datasetBuilder.setAuthentication(authIntent);

                    // Support single-field username filling and dual-field; keep locked values empty until AutofillAuthActivity authenticates
                    boolean attachedField = false;
                    if (fields.usernameId != null && cred.username != null && !cred.username.isEmpty()) {
                        datasetBuilder.setValue(fields.usernameId, AutofillValue.forText(""), presentation);
                        attachedField = true;
                    }
                    if (fields.passwordId != null && cred.password != null && !cred.password.isEmpty()) {
                        datasetBuilder.setValue(fields.passwordId, AutofillValue.forText(""), presentation);
                        attachedField = true;
                    }
                    if (!attachedField) {
                        continue;
                    }

                    responseBuilder.addDataset(datasetBuilder.build());
                    addedDatasets++;
                } catch (Throwable dt) {
                    android.util.Log.w("VaultGuardAutofill", "Failed adding dataset: " + dt.getMessage());
                }
            }

            // Configure AutoSave trigger
            if (fields.passwordId != null) {
                try {
                    SaveInfo.Builder saveInfoBuilder = new SaveInfo.Builder(
                            SaveInfo.SAVE_DATA_TYPE_PASSWORD,
                            new AutofillId[]{fields.passwordId}
                    );
                    if (fields.usernameId != null && !fields.usernameId.equals(fields.passwordId)) {
                        saveInfoBuilder.setOptionalIds(new AutofillId[]{fields.usernameId});
                    }
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                        saveInfoBuilder.setFlags(SaveInfo.FLAG_SAVE_ON_ALL_VIEWS_INVISIBLE);
                    }
                    responseBuilder.setSaveInfo(saveInfoBuilder.build());
                } catch (Throwable st) {
                    android.util.Log.w("VaultGuardAutofill", "SaveInfo build failed: " + st.getMessage());
                }
            }

            if (addedDatasets > 0 || fields.passwordId != null) {
                android.util.Log.i("VaultGuardAutofill", "onFillRequest: Returning FillResponse with " + addedDatasets + " datasets");
                callback.onSuccess(responseBuilder.build());
            } else {
                callback.onSuccess(null);
            }
        } catch (Throwable t) {
            android.util.Log.e("VaultGuardAutofill", "Safe catch onFillRequest error", t);
            try {
                callback.onSuccess(null);
            } catch (Exception ignored) {}
        }
    }

    @Override
    public void onSaveRequest(SaveRequest request, SaveCallback callback) {
        try {
            if (request == null) {
                callback.onSuccess();
                return;
            }

            List<FillContext> contexts = request.getFillContexts();
            if (contexts == null || contexts.isEmpty()) {
                callback.onSuccess();
                return;
            }

            FormFields fields = new FormFields();
            String packageName = null;

            // Iterate over ALL contexts (crucial for multi-step logins where screen 1 has username and screen 2 has password)
            for (FillContext ctx : contexts) {
                if (ctx != null && ctx.getStructure() != null) {
                    AssistStructure structure = ctx.getStructure();
                    if (packageName == null && structure.getActivityComponent() != null) {
                        packageName = structure.getActivityComponent().getPackageName();
                    }
                    if (packageName == null) {
                        try {
                            if (structure.getWindowNodeCount() > 0 && structure.getWindowNodeAt(0) != null) {
                                AssistStructure.ViewNode root = structure.getWindowNodeAt(0).getRootViewNode();
                                if (root != null && root.getIdPackage() != null) {
                                    packageName = root.getIdPackage();
                                }
                            }
                        } catch (Exception ignored) {}
                    }
                    traverseStructure(structure, fields, true);
                }
            }

            android.util.Log.i("VaultGuardAutofill", "onSaveRequest: captured pending AutoSave candidate=" +
                    (fields.passwordValue != null && !fields.passwordValue.isEmpty()));

            // Never capture lockscreen PINs, system settings, or VaultGuard master password
            if (packageName == null || isExcludedPackage(packageName)) {
                android.util.Log.d("VaultGuardAutofill", "onSaveRequest: package excluded: " + packageName);
                callback.onSuccess();
                return;
            }

            if (fields.passwordValue != null && !fields.passwordValue.isEmpty()) {
                VaultGuardAutofillDatabase db = VaultGuardAutofillDatabase.getInstance(this);
                String pendingId = db.savePendingAutoSave(
                        packageName,
                        fields.webDomain,
                        fields.usernameValue != null ? fields.usernameValue : "",
                        fields.passwordValue
                );
                android.util.Log.i("VaultGuardAutofill", "onSaveRequest: successfully recorded pending AutoSave id=" + pendingId);
            } else {
                android.util.Log.w("VaultGuardAutofill", "onSaveRequest: no password captured to autosave");
            }

            callback.onSuccess();
        } catch (Throwable t) {
            android.util.Log.e("VaultGuardAutofill", "Safe catch onSaveRequest error", t);
            try {
                callback.onSuccess();
            } catch (Exception ignored) {}
        }
    }

    private void traverseStructure(AssistStructure structure, FormFields fields, boolean isSave) {
        if (structure == null) return;
        try {
            int windowNodes = structure.getWindowNodeCount();
            for (int i = 0; i < windowNodes; i++) {
                AssistStructure.WindowNode windowNode = structure.getWindowNodeAt(i);
                if (windowNode != null) {
                    traverseNode(windowNode.getRootViewNode(), fields, isSave);
                }
            }

            // Post-traversal resolution: assign final usernameId
            if (fields.explicitUsernameId != null) {
                fields.usernameId = fields.explicitUsernameId;
                fields.usernameValue = fields.explicitUsernameValue;
            } else if (fields.passwordId != null && fields.fallbackUsernameId != null) {
                // If a verified password field exists on screen, pair it with the fallback editable field
                fields.usernameId = fields.fallbackUsernameId;
                fields.usernameValue = fields.fallbackUsernameValue;
            }
        } catch (Throwable t) {
            android.util.Log.w("VaultGuardAutofill", "traverseStructure warning", t);
        }
    }

    private void traverseNode(AssistStructure.ViewNode node, FormFields fields, boolean isSave) {
        if (node == null) return;
        try {
            // Check web domain (e.g. Chrome browser)
            if (node.getWebDomain() != null && !node.getWebDomain().isEmpty()) {
                fields.webDomain = node.getWebDomain();
            }

            String[] autofillHints = node.getAutofillHints();
            int inputType = node.getInputType();
            String hint = node.getHint() != null ? node.getHint().toLowerCase() : "";
            String idEntry = node.getIdEntry() != null ? node.getIdEntry().toLowerCase() : "";
            String className = node.getClassName() != null ? node.getClassName() : "";
            String contentDesc = node.getContentDescription() != null ? node.getContentDescription().toString().toLowerCase() : "";

            boolean isPassword = false;
            boolean isUsername = false;

            // Check if field is explicitly anti-login (comment box, chat, message, search bar, etc.)
            boolean isAntiLogin = isAntiLoginField(inputType, hint, idEntry, contentDesc, className);

            // 1. Password detection via AutofillHints (supports login & signup hints like newPassword / current-password)
            if (autofillHints != null) {
                for (String h : autofillHints) {
                    if (h != null && (View.AUTOFILL_HINT_PASSWORD.equalsIgnoreCase(h) || h.toLowerCase().contains("password"))) {
                        isPassword = true;
                        break;
                    }
                }
            }
            if (!isPassword) {
                int classType = inputType & InputType.TYPE_MASK_CLASS;
                int variation = inputType & InputType.TYPE_MASK_VARIATION;
                if (classType == InputType.TYPE_CLASS_TEXT &&
                        (variation == InputType.TYPE_TEXT_VARIATION_PASSWORD ||
                         variation == InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD ||
                         variation == InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD)) {
                    isPassword = true;
                } else if (hint.contains("password") || idEntry.contains("password") || idEntry.contains("pass") ||
                           contentDesc.contains("password") || contentDesc.contains("pass")) {
                    if (!hint.contains("forgot") && !idEntry.contains("forgot") && !contentDesc.contains("forgot") &&
                        !className.contains("Button") && !className.contains("ImageView")) {
                        isPassword = true;
                    }
                }
            }

            // 2. Extra password/credential hints from class and contentDescription
            if (!isPassword && (className.contains("Password") || contentDesc.contains("password") || contentDesc.contains("pwd"))) {
                if (!className.contains("Button") && !className.contains("ImageView") && !contentDesc.contains("forgot")) {
                    isPassword = true;
                }
            }

            // 3. Username / identifier detection (STRICT: only if NOT an anti-login field)
            if (!isPassword && !isAntiLogin) {
                boolean isExplicit = isExplicitLoginIdentifier(autofillHints, inputType, hint, idEntry, contentDesc);
                if (isExplicit) {
                    isUsername = true;
                    fields.hasExplicitSingleFieldLogin = true;
                } else if (className.contains("EditText")) {
                    // Non-explicit editable field: could potentially be a username ONLY IF paired with a password field
                    if (fields.fallbackUsernameId == null) {
                        fields.fallbackUsernameId = node.getAutofillId();
                        if (isSave && node.getAutofillValue() != null && node.getAutofillValue().isText()) {
                            CharSequence text = node.getAutofillValue().getTextValue();
                            if (text != null && text.length() > 0) fields.fallbackUsernameValue = text.toString();
                        } else if (isSave && node.getText() != null && node.getText().length() > 0) {
                            fields.fallbackUsernameValue = node.getText().toString();
                        }
                    }
                }
            }

            if (isPassword && fields.passwordId == null) {
                fields.passwordId = node.getAutofillId();
                if (isSave && node.getAutofillValue() != null && node.getAutofillValue().isText()) {
                    CharSequence text = node.getAutofillValue().getTextValue();
                    if (text != null && text.length() > 0) fields.passwordValue = text.toString();
                } else if (isSave && node.getText() != null && node.getText().length() > 0) {
                    fields.passwordValue = node.getText().toString();
                }
            } else if (isUsername && fields.explicitUsernameId == null) {
                fields.explicitUsernameId = node.getAutofillId();
                if (isSave && node.getAutofillValue() != null && node.getAutofillValue().isText()) {
                    CharSequence text = node.getAutofillValue().getTextValue();
                    if (text != null && text.length() > 0) fields.explicitUsernameValue = text.toString();
                } else if (isSave && node.getText() != null && node.getText().length() > 0) {
                    fields.explicitUsernameValue = node.getText().toString();
                }
            }

            // On save, fallback to extracting email from any static view or label (e.g. Google Sign-In step 2 email banner)
            if (isSave && (fields.usernameValue == null || fields.usernameValue.isEmpty()) && node.getText() != null) {
                String txt = node.getText().toString().trim();
                if (txt.contains("@") && txt.matches("^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\\.[a-zA-Z]{2,}$")) {
                    fields.usernameValue = txt;
                }
            }

            int childCount = node.getChildCount();
            for (int i = 0; i < childCount; i++) {
                traverseNode(node.getChildAt(i), fields, isSave);
            }
        } catch (Throwable t) {
            android.util.Log.w("VaultGuardAutofill", "traverseNode warning", t);
        }
    }
}
