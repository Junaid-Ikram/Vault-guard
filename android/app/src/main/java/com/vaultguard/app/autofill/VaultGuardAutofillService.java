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

        // 5. Core Android OS Framework
        if (pkg.equals("android") || pkg.startsWith("android.") || pkg.startsWith("com.android.internal")) return true;
        if (pkg.startsWith("com.google.android.gms") || pkg.startsWith("com.google.android.gsf")) return true;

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
                callback.onSuccess(null);
                return;
            }

            FormFields fields = new FormFields();
            traverseStructure(structure, fields, false);

            if (fields.usernameId == null && fields.passwordId == null) {
                callback.onSuccess(null);
                return;
            }

            VaultGuardAutofillDatabase db = VaultGuardAutofillDatabase.getInstance(this);
            List<VaultGuardAutofillDatabase.CredentialRecord> credentials = db.getCredentialsForApp(packageName, fields.webDomain);

            if (credentials == null || credentials.isEmpty()) {
                // No credentials matched - check if we should provide SaveInfo for AutoSave
                if (fields.passwordId != null) {
                    try {
                        FillResponse.Builder responseBuilder = new FillResponse.Builder();
                        boolean hasDistinctUser = fields.usernameId != null && !fields.usernameId.equals(fields.passwordId);
                        SaveInfo.Builder saveInfoBuilder = new SaveInfo.Builder(
                                SaveInfo.SAVE_DATA_TYPE_PASSWORD,
                                hasDistinctUser ?
                                        new AutofillId[]{fields.usernameId, fields.passwordId} :
                                        new AutofillId[]{fields.passwordId}
                        );
                        responseBuilder.setSaveInfo(saveInfoBuilder.build());
                        callback.onSuccess(responseBuilder.build());
                        return;
                    } catch (Throwable t) {
                        android.util.Log.w("VaultGuardAutofill", "SaveInfo build failed: " + t.getMessage());
                    }
                }
                callback.onSuccess(null);
                return;
            }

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

                    if (fields.usernameId != null && cred.username != null) {
                        datasetBuilder.setValue(fields.usernameId, AutofillValue.forText(cred.username), presentation);
                    }
                    if (fields.passwordId != null && cred.password != null) {
                        datasetBuilder.setValue(fields.passwordId, AutofillValue.forText(cred.password), presentation);
                    }

                    responseBuilder.addDataset(datasetBuilder.build());
                    addedDatasets++;
                } catch (Throwable dt) {
                    android.util.Log.w("VaultGuardAutofill", "Failed adding dataset: " + dt.getMessage());
                }
            }

            // Configure AutoSave trigger (only for non-excluded apps)
            if (fields.passwordId != null) {
                try {
                    boolean hasDistinctUser = fields.usernameId != null && !fields.usernameId.equals(fields.passwordId);
                    SaveInfo.Builder saveInfoBuilder = new SaveInfo.Builder(
                            SaveInfo.SAVE_DATA_TYPE_PASSWORD,
                            hasDistinctUser ?
                                    new AutofillId[]{fields.usernameId, fields.passwordId} :
                                    new AutofillId[]{fields.passwordId}
                    );
                    responseBuilder.setSaveInfo(saveInfoBuilder.build());
                } catch (Throwable st) {
                    android.util.Log.w("VaultGuardAutofill", "SaveInfo build failed: " + st.getMessage());
                }
            }

            if (addedDatasets > 0 || fields.passwordId != null) {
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

            FillContext latestContext = contexts.get(contexts.size() - 1);
            if (latestContext == null) {
                callback.onSuccess();
                return;
            }

            AssistStructure structure = latestContext.getStructure();
            if (structure == null) {
                callback.onSuccess();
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

            // Never capture lockscreen PINs, system settings, or VaultGuard master password
            if (packageName == null || isExcludedPackage(packageName)) {
                callback.onSuccess();
                return;
            }

            FormFields fields = new FormFields();
            traverseStructure(structure, fields, true);

            if (fields.passwordValue != null && !fields.passwordValue.isEmpty()) {
                VaultGuardAutofillDatabase db = VaultGuardAutofillDatabase.getInstance(this);
                db.savePendingAutoSave(
                        packageName,
                        fields.webDomain,
                        fields.usernameValue != null ? fields.usernameValue : "",
                        fields.passwordValue
                );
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

        boolean isPassword = false;
        boolean isUsername = false;

        // Password detection
        if (autofillHints != null) {
            for (String h : autofillHints) {
                if (View.AUTOFILL_HINT_PASSWORD.equalsIgnoreCase(h)) {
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
            } else if (hint.contains("password") || idEntry.contains("password") || idEntry.contains("pass")) {
                isPassword = true;
            }
        }

        // Username / identifier detection
        if (!isPassword) {
            if (autofillHints != null) {
                for (String h : autofillHints) {
                    if (View.AUTOFILL_HINT_USERNAME.equalsIgnoreCase(h) ||
                        View.AUTOFILL_HINT_EMAIL_ADDRESS.equalsIgnoreCase(h) ||
                        View.AUTOFILL_HINT_PHONE.equalsIgnoreCase(h)) {
                        isUsername = true;
                        break;
                    }
                }
            }
            if (!isUsername) {
                int classType = inputType & InputType.TYPE_MASK_CLASS;
                int variation = inputType & InputType.TYPE_MASK_VARIATION;
                if (classType == InputType.TYPE_CLASS_TEXT &&
                        (variation == InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS ||
                         variation == InputType.TYPE_TEXT_VARIATION_WEB_EMAIL_ADDRESS)) {
                    isUsername = true;
                } else if (classType == InputType.TYPE_CLASS_PHONE) {
                    isUsername = true;
                } else if (hint.contains("user") || hint.contains("email") || hint.contains("phone") ||
                           hint.contains("mobile") || hint.contains("login") || hint.contains("account") ||
                           hint.contains("number") || idEntry.contains("user") || idEntry.contains("email") ||
                           idEntry.contains("phone") || idEntry.contains("mobile") || idEntry.contains("login") ||
                           idEntry.contains("account") || idEntry.contains("identifier")) {
                    isUsername = true;
                }
            }
        }

        if (isPassword && fields.passwordId == null) {
            fields.passwordId = node.getAutofillId();
            if (isSave && node.getAutofillValue() != null && node.getAutofillValue().isText()) {
                CharSequence text = node.getAutofillValue().getTextValue();
                if (text != null) fields.passwordValue = text.toString();
            } else if (isSave && node.getText() != null) {
                fields.passwordValue = node.getText().toString();
            }
        } else if (isUsername && fields.usernameId == null) {
            fields.usernameId = node.getAutofillId();
            if (isSave && node.getAutofillValue() != null && node.getAutofillValue().isText()) {
                CharSequence text = node.getAutofillValue().getTextValue();
                if (text != null) fields.usernameValue = text.toString();
            } else if (isSave && node.getText() != null) {
                fields.usernameValue = node.getText().toString();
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
