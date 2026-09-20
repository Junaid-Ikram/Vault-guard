package com.vaultguard.app.autofill;

import android.app.PendingIntent;
import android.app.assist.AssistStructure;
import android.content.Context;
import android.content.Intent;
import android.content.IntentSender;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.service.autofill.Dataset;
import android.text.InputType;
import android.view.LayoutInflater;
import android.view.View;
import android.view.autofill.AutofillId;
import android.view.autofill.AutofillManager;
import android.view.autofill.AutofillValue;
import android.widget.LinearLayout;
import android.widget.RemoteViews;
import android.widget.TextView;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.biometric.BiometricManager;
import androidx.biometric.BiometricPrompt;
import androidx.core.content.ContextCompat;
import androidx.fragment.app.FragmentActivity;

import com.vaultguard.app.R;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Executor;

/**
 * Authentication challenge activity for Android AutoFill.
 * Features:
 * 1. Direct biometric auth + fill when a specific credential is clicked (no redundant second dialog).
 * 2. Google Password Manager style bottom sheet when multiple accounts need to be selected.
 * 3. Robust fallback to AssistStructure if AutofillIds are missing.
 */
public class AutofillAuthActivity extends FragmentActivity {

    public static final String EXTRA_CREDENTIAL_ID = "extra_credential_id";
    public static final String EXTRA_PACKAGE_NAME = "extra_package_name";
    public static final String EXTRA_DOMAIN = "extra_domain";
    public static final String EXTRA_USERNAME_AUTOFILL_ID = "extra_username_autofill_id";
    public static final String EXTRA_PASSWORD_AUTOFILL_ID = "extra_password_autofill_id";

    public static IntentSender createAuthIntentSender(Context context, String credentialId,
                                                      String packageName, String domain,
                                                      AutofillId usernameId, AutofillId passwordId, int requestCode) {
        Intent intent = new Intent(context, AutofillAuthActivity.class);
        intent.setData(Uri.parse("vaultguard://credential/" + (credentialId != null ? credentialId : "all") + "/" + requestCode));
        intent.putExtra(EXTRA_CREDENTIAL_ID, credentialId);
        intent.putExtra(EXTRA_PACKAGE_NAME, packageName);
        intent.putExtra(EXTRA_DOMAIN, domain);
        intent.putExtra(EXTRA_USERNAME_AUTOFILL_ID, usernameId);
        intent.putExtra(EXTRA_PASSWORD_AUTOFILL_ID, passwordId);

        int flags = PendingIntent.FLAG_UPDATE_CURRENT;
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            flags |= PendingIntent.FLAG_MUTABLE;
        }

        PendingIntent pendingIntent = PendingIntent.getActivity(
                context,
                requestCode,
                intent,
                flags
        );
        return pendingIntent.getIntentSender();
    }

    @Override
    protected void onCreate(@Nullable Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        String credentialId = getIntent().getStringExtra(EXTRA_CREDENTIAL_ID);
        String packageName = getIntent().getStringExtra(EXTRA_PACKAGE_NAME);
        String domain = getIntent().getStringExtra(EXTRA_DOMAIN);

        AutofillId usernameId = null;
        AutofillId passwordId = null;
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                usernameId = getIntent().getParcelableExtra(EXTRA_USERNAME_AUTOFILL_ID, AutofillId.class);
                passwordId = getIntent().getParcelableExtra(EXTRA_PASSWORD_AUTOFILL_ID, AutofillId.class);
            } else {
                usernameId = getIntent().getParcelableExtra(EXTRA_USERNAME_AUTOFILL_ID);
                passwordId = getIntent().getParcelableExtra(EXTRA_PASSWORD_AUTOFILL_ID);
            }
        } catch (Exception e) {
            try {
                usernameId = getIntent().getParcelableExtra(EXTRA_USERNAME_AUTOFILL_ID);
                passwordId = getIntent().getParcelableExtra(EXTRA_PASSWORD_AUTOFILL_ID);
            } catch (Exception ignored) {}
        }

        VaultGuardAutofillDatabase db = VaultGuardAutofillDatabase.getInstance(this);

        // 1. If the user already clicked a specific credential in the inline dropdown:
        // IMMEDIATELY authenticate and fill that credential. DO NOT SHOW A SECOND DIALOG BOX!
        if (credentialId != null && !credentialId.isEmpty()) {
            VaultGuardAutofillDatabase.CredentialRecord selected = db.getCredentialById(credentialId);
            if (selected != null) {
                promptBiometric(selected, usernameId, passwordId, true);
                return;
            }
        }

        // 2. Otherwise (account picker mode or credentialId is null):
        List<VaultGuardAutofillDatabase.CredentialRecord> matches = null;
        if (packageName != null && !packageName.isEmpty()) {
            matches = db.getCredentialsForApp(packageName, domain);
        }

        if (matches == null || matches.isEmpty()) {
            setResult(RESULT_CANCELED);
            finish();
            return;
        }

        if (matches.size() == 1) {
            // Only 1 account exists: fill directly with biometric
            promptBiometric(matches.get(0), usernameId, passwordId, true);
        } else {
            // Multiple accounts: show Google Password Manager style bottom sheet
            showBottomSheetPicker(matches, packageName, domain, usernameId, passwordId);
        }
    }

    private void showBottomSheetPicker(final List<VaultGuardAutofillDatabase.CredentialRecord> matches,
                                       final String packageName,
                                       final String domain,
                                       final AutofillId usernameId,
                                       final AutofillId passwordId) {
        setContentView(R.layout.autofill_account_picker);

        View root = findViewById(R.id.picker_root);
        View bottomSheet = findViewById(R.id.bottom_sheet);
        TextView heading = findViewById(R.id.picker_heading);
        LinearLayout listContainer = findViewById(R.id.picker_credentials_list);
        TextView cancelBtn = findViewById(R.id.picker_cancel);
        TextView moreBtn = findViewById(R.id.picker_more);

        String appName = getAppDisplayName(packageName, domain, matches);
        if (heading != null) {
            heading.setText("Choose a saved password for " + appName);
        }

        // Dismiss on clicking background scrim
        if (root != null) {
            root.setOnClickListener(v -> {
                setResult(RESULT_CANCELED);
                finish();
            });
        }
        if (bottomSheet != null) {
            bottomSheet.setOnClickListener(v -> {
                // Prevent scrim click propagation
            });
        }

        // Cancel button
        if (cancelBtn != null) {
            cancelBtn.setOnClickListener(v -> {
                setResult(RESULT_CANCELED);
                finish();
            });
        }

        // More saved sign-ins link
        if (moreBtn != null) {
            moreBtn.setOnClickListener(v -> {
                try {
                    Intent launchIntent = getPackageManager().getLaunchIntentForPackage(getPackageName());
                    if (launchIntent != null) {
                        launchIntent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                        startActivity(launchIntent);
                    }
                } catch (Exception ignored) {}
                setResult(RESULT_CANCELED);
                finish();
            });
        }

        // Populate accounts list
        if (listContainer != null) {
            LayoutInflater inflater = LayoutInflater.from(this);
            listContainer.removeAllViews();

            for (int i = 0; i < matches.size(); i++) {
                final VaultGuardAutofillDatabase.CredentialRecord cred = matches.get(i);
                View itemView = inflater.inflate(R.layout.autofill_picker_item, listContainer, false);

                View rootItem = itemView.findViewById(R.id.picker_item_root);
                View row = itemView.findViewById(R.id.picker_item_row);
                TextView itemDomain = itemView.findViewById(R.id.picker_item_domain);
                TextView itemUsername = itemView.findViewById(R.id.picker_item_username);
                View itemDivider = itemView.findViewById(R.id.picker_item_divider);

                String displayDomain = formatDomain(cred.domain, cred.title, cred.appName);

                if (itemDomain != null) {
                    itemDomain.setText(displayDomain);
                }
                if (itemUsername != null) {
                    itemUsername.setText(cred.username != null && !cred.username.isEmpty() ? cred.username : "Account " + (i + 1));
                }

                if (itemDivider != null && i == matches.size() - 1) {
                    itemDivider.setVisibility(View.GONE);
                }

                View.OnClickListener clickListener = v -> {
                    promptBiometric(cred, usernameId, passwordId, false);
                };

                itemView.setOnClickListener(clickListener);
                if (rootItem != null) rootItem.setOnClickListener(clickListener);
                if (row != null) row.setOnClickListener(clickListener);

                listContainer.addView(itemView);
            }
        }
    }

    private void promptBiometric(final VaultGuardAutofillDatabase.CredentialRecord cred,
                                 final AutofillId usernameId,
                                 final AutofillId passwordId,
                                 final boolean finishOnError) {
        BiometricManager biometricManager = BiometricManager.from(this);
        int canAuth = -1;
        try {
            canAuth = biometricManager.canAuthenticate(
                    BiometricManager.Authenticators.BIOMETRIC_STRONG | BiometricManager.Authenticators.DEVICE_CREDENTIAL
            );
        } catch (Exception e) {
            canAuth = -1;
        }

        if (canAuth != BiometricManager.BIOMETRIC_SUCCESS) {
            // Fallback: no lock screen or biometric hardware enrolled, fill directly
            fillAndFinish(cred, usernameId, passwordId);
            return;
        }

        try {
            Executor executor = ContextCompat.getMainExecutor(this);
            BiometricPrompt biometricPrompt = new BiometricPrompt(this, executor,
                    new BiometricPrompt.AuthenticationCallback() {
                        @Override
                        public void onAuthenticationError(int errorCode, @NonNull CharSequence errString) {
                            super.onAuthenticationError(errorCode, errString);
                            if (finishOnError || errorCode == BiometricPrompt.ERROR_USER_CANCELED || errorCode == BiometricPrompt.ERROR_NEGATIVE_BUTTON) {
                                if (finishOnError) {
                                    setResult(RESULT_CANCELED);
                                    finish();
                                }
                            }
                        }

                        @Override
                        public void onAuthenticationSucceeded(@NonNull BiometricPrompt.AuthenticationResult result) {
                            super.onAuthenticationSucceeded(result);
                            fillAndFinish(cred, usernameId, passwordId);
                        }

                        @Override
                        public void onAuthenticationFailed() {
                            super.onAuthenticationFailed();
                        }
                    });

            BiometricPrompt.PromptInfo promptInfo = new BiometricPrompt.PromptInfo.Builder()
                    .setTitle("Unlock VaultGuard")
                    .setSubtitle("Authenticate to autofill " + (cred.username != null && !cred.username.isEmpty() ? cred.username : "credentials"))
                    .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG | BiometricManager.Authenticators.DEVICE_CREDENTIAL)
                    .build();

            biometricPrompt.authenticate(promptInfo);
        } catch (Exception e) {
            // Fail-safe: if biometric prompt crashes or cannot be displayed, fill directly
            fillAndFinish(cred, usernameId, passwordId);
        }
    }

    public static String formatDomain(String domain, String title, String appName) {
        String raw = "";
        if (appName != null && !appName.trim().isEmpty()) {
            raw = appName.trim();
        } else if (title != null && !title.trim().isEmpty() && (domain == null || !title.equalsIgnoreCase(domain))) {
            raw = title.trim();
        } else if (domain != null && !domain.trim().isEmpty()) {
            raw = domain.trim();
        }

        if (raw.isEmpty()) return "Facebook";

        String clean = raw.toLowerCase();
        if (clean.startsWith("https://")) clean = clean.substring(8);
        if (clean.startsWith("http://")) clean = clean.substring(7);
        if (clean.startsWith("www.")) clean = clean.substring(4);
        int slashIdx = clean.indexOf('/');
        if (slashIdx > 0) clean = clean.substring(0, slashIdx);
        int colonIdx = clean.indexOf(':');
        if (colonIdx > 0) clean = clean.substring(0, colonIdx);

        if (clean.equals("facebook.com") || clean.equals("facebook")) {
            return "Facebook";
        }

        if (!clean.contains(".")) {
            return Character.toUpperCase(clean.charAt(0)) + clean.substring(1);
        }

        return clean;
    }

    private String getAppDisplayName(String packageName, String domain, List<VaultGuardAutofillDatabase.CredentialRecord> matches) {
        if (matches != null && !matches.isEmpty()) {
            for (VaultGuardAutofillDatabase.CredentialRecord c : matches) {
                String formatted = formatDomain(c.domain, c.title, c.appName);
                if (formatted.equalsIgnoreCase("Facebook")) {
                    return "Facebook";
                }
                if (!formatted.isEmpty() && !formatted.contains(".")) {
                    return formatted;
                }
            }
        }

        if (domain != null && !domain.isEmpty()) {
            return formatDomain(domain, null, null);
        }

        if (packageName != null && !packageName.isEmpty()) {
            try {
                PackageManager pm = getPackageManager();
                ApplicationInfo appInfo = pm.getApplicationInfo(packageName, 0);
                CharSequence label = pm.getApplicationLabel(appInfo);
                if (label != null && label.length() > 0) {
                    return label.toString();
                }
            } catch (Exception ignored) {}

            String[] parts = packageName.split("\\.");
            for (int i = parts.length - 1; i >= 0; i--) {
                String part = parts[i];
                if (!part.equals("com") && !part.equals("org") && !part.equals("net") &&
                    !part.equals("android") && !part.equals("app") && !part.equals("mobile")) {
                    return Character.toUpperCase(part.charAt(0)) + part.substring(1);
                }
            }
        }

        return "Facebook";
    }

    private void fillAndFinish(VaultGuardAutofillDatabase.CredentialRecord cred,
                              AutofillId usernameId, AutofillId passwordId) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O || cred == null) {
            setResult(RESULT_CANCELED);
            finish();
            return;
        }

        // If IDs are missing from intent, extract them from AssistStructure
        if (usernameId == null && passwordId == null) {
            try {
                AssistStructure structure = getIntent().getParcelableExtra(AutofillManager.EXTRA_ASSIST_STRUCTURE);
                if (structure != null) {
                    AutofillId[] extracted = extractAutofillIds(structure);
                    if (extracted != null) {
                        usernameId = extracted[0];
                        passwordId = extracted[1];
                    }
                }
            } catch (Exception ignored) {}
        }

        if (usernameId == null && passwordId == null) {
            setResult(RESULT_CANCELED);
            finish();
            return;
        }

        RemoteViews presentation = new RemoteViews(getPackageName(), R.layout.autofill_dataset_item);
        String displayTitle = formatDomain(cred.domain, cred.title, cred.appName);
        presentation.setTextViewText(R.id.autofill_title, displayTitle);
        presentation.setTextViewText(R.id.autofill_subtitle, cred.username != null ? cred.username : "");

        Dataset.Builder datasetBuilder = new Dataset.Builder();
        boolean hasValues = false;

        if (usernameId != null && cred.username != null && !cred.username.isEmpty()) {
            datasetBuilder.setValue(usernameId, AutofillValue.forText(cred.username), presentation);
            hasValues = true;
        }
        if (passwordId != null && cred.password != null && !cred.password.isEmpty()) {
            datasetBuilder.setValue(passwordId, AutofillValue.forText(cred.password), presentation);
            hasValues = true;
        }

        if (!hasValues) {
            setResult(RESULT_CANCELED);
            finish();
            return;
        }

        Dataset dataset = datasetBuilder.build();
        Intent replyIntent = new Intent();
        replyIntent.putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, dataset);
        setResult(RESULT_OK, replyIntent);
        finish();
    }

    private AutofillId[] extractAutofillIds(AssistStructure structure) {
        if (structure == null) return null;
        AutofillId[] result = new AutofillId[2]; // [0] = username, [1] = password
        int windowCount = structure.getWindowNodeCount();
        for (int i = 0; i < windowCount; i++) {
            AssistStructure.WindowNode windowNode = structure.getWindowNodeAt(i);
            findIdsInNode(windowNode.getRootViewNode(), result);
            if (result[0] != null && result[1] != null) break;
        }
        return (result[0] != null || result[1] != null) ? result : null;
    }

    private void findIdsInNode(AssistStructure.ViewNode node, AutofillId[] result) {
        if (node == null) return;
        String[] hints = node.getAutofillHints();
        int inputType = node.getInputType();
        String hint = node.getHint() != null ? node.getHint().toString().toLowerCase() : "";
        String idEntry = node.getIdEntry() != null ? node.getIdEntry().toLowerCase() : "";

        if (result[1] == null) {
            boolean isPassword = false;
            if (hints != null) {
                for (String h : hints) {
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
            if (isPassword) {
                result[1] = node.getAutofillId();
            }
        }

        if (result[0] == null) {
            boolean isUser = false;
            if (hints != null) {
                for (String h : hints) {
                    if (View.AUTOFILL_HINT_USERNAME.equalsIgnoreCase(h) ||
                        View.AUTOFILL_HINT_EMAIL_ADDRESS.equalsIgnoreCase(h) ||
                        View.AUTOFILL_HINT_PHONE.equalsIgnoreCase(h)) {
                        isUser = true;
                        break;
                    }
                }
            }
            if (!isUser) {
                int classType = inputType & InputType.TYPE_MASK_CLASS;
                int variation = inputType & InputType.TYPE_MASK_VARIATION;
                if (classType == InputType.TYPE_CLASS_TEXT &&
                        (variation == InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS ||
                         variation == InputType.TYPE_TEXT_VARIATION_WEB_EMAIL_ADDRESS)) {
                    isUser = true;
                } else if (classType == InputType.TYPE_CLASS_PHONE) {
                    isUser = true;
                } else if (hint.contains("user") || hint.contains("email") || hint.contains("phone") ||
                           hint.contains("mobile") || hint.contains("login") || hint.contains("account") ||
                           idEntry.contains("user") || idEntry.contains("email") || idEntry.contains("login")) {
                    isUser = true;
                }
            }
            if (isUser) {
                result[0] = node.getAutofillId();
            }
        }

        int childCount = node.getChildCount();
        for (int i = 0; i < childCount; i++) {
            findIdsInNode(node.getChildAt(i), result);
        }
    }

    @Override
    public void finish() {
        super.finish();
        overridePendingTransition(0, R.anim.slide_down);
    }
}
