package com.vaultguard.app.autofill;

import android.content.ContentValues;
import android.content.Context;
import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;
import android.database.sqlite.SQLiteOpenHelper;

import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

/**
 * Encrypted SQLite Database for native Android AutoFill & AutoSave.
 * Passwords are encrypted with AES-256-GCM via VaultGuardKeystore before being written to disk.
 */
public class VaultGuardAutofillDatabase extends SQLiteOpenHelper {

    private static final String DATABASE_NAME = "vaultguard_autofill.db";
    private static final int DATABASE_VERSION = 1;

    public static final String TABLE_CREDENTIALS = "autofill_credentials";
    public static final String COL_ID = "id";
    public static final String COL_TITLE = "title";
    public static final String COL_USERNAME = "username";
    public static final String COL_ENC_PASSWORD = "encrypted_password";
    public static final String COL_PACKAGE_ID = "package_id";
    public static final String COL_DOMAIN = "domain";
    public static final String COL_APP_NAME = "app_name";
    public static final String COL_UPDATED_AT = "updated_at";

    public static final String TABLE_PENDING = "pending_autosaves";
    public static final String COL_PENDING_ID = "id";
    public static final String COL_PENDING_PACKAGE = "package_id";
    public static final String COL_PENDING_DOMAIN = "domain";
    public static final String COL_PENDING_USERNAME = "username";
    public static final String COL_PENDING_ENC_PASSWORD = "encrypted_password";
    public static final String COL_PENDING_CREATED_AT = "created_at";
    public static final String COL_PENDING_STATUS = "status";

    private static final long PENDING_TTL_MS = 24 * 60 * 60 * 1000L; // 24 hours TTL

    private static VaultGuardAutofillDatabase sInstance;

    public static synchronized VaultGuardAutofillDatabase getInstance(Context context) {
        if (sInstance == null) {
            sInstance = new VaultGuardAutofillDatabase(context.getApplicationContext());
        }
        return sInstance;
    }

    public static class CredentialRecord {
        public String id;
        public String title;
        public String username;
        public String password; // decrypted in memory only when requested
        public String packageId;
        public String domain;
        public String appName;
        public long updatedAt;
    }

    public static class PendingAutoSave {
        public String id;
        public String packageId;
        public String domain;
        public String username;
        public String password;
        public long createdAt;
        public String status;
    }

    private VaultGuardAutofillDatabase(Context context) {
        super(context, DATABASE_NAME, null, DATABASE_VERSION);
    }

    @Override
    public void onCreate(SQLiteDatabase db) {
        db.execSQL("CREATE TABLE IF NOT EXISTS " + TABLE_CREDENTIALS + " (" +
                COL_ID + " TEXT PRIMARY KEY, " +
                COL_TITLE + " TEXT, " +
                COL_USERNAME + " TEXT, " +
                COL_ENC_PASSWORD + " TEXT, " +
                COL_PACKAGE_ID + " TEXT, " +
                COL_DOMAIN + " TEXT, " +
                COL_APP_NAME + " TEXT, " +
                COL_UPDATED_AT + " INTEGER);");

        db.execSQL("CREATE INDEX IF NOT EXISTS idx_cred_pkg ON " + TABLE_CREDENTIALS + " (" + COL_PACKAGE_ID + ");");
        db.execSQL("CREATE INDEX IF NOT EXISTS idx_cred_dom ON " + TABLE_CREDENTIALS + " (" + COL_DOMAIN + ");");

        db.execSQL("CREATE TABLE IF NOT EXISTS " + TABLE_PENDING + " (" +
                COL_PENDING_ID + " TEXT PRIMARY KEY, " +
                COL_PENDING_PACKAGE + " TEXT, " +
                COL_PENDING_DOMAIN + " TEXT, " +
                COL_PENDING_USERNAME + " TEXT, " +
                COL_PENDING_ENC_PASSWORD + " TEXT, " +
                COL_PENDING_CREATED_AT + " INTEGER, " +
                COL_PENDING_STATUS + " TEXT DEFAULT 'pending');");
    }

    @Override
    public void onUpgrade(SQLiteDatabase db, int oldVersion, int newVersion) {
        db.execSQL("DROP TABLE IF EXISTS " + TABLE_CREDENTIALS);
        db.execSQL("DROP TABLE IF EXISTS " + TABLE_PENDING);
        onCreate(db);
    }

    /**
     * Upserts a credential record from the web vault into native AutoFill database.
     * Plaintext password is encrypted via VaultGuardKeystore before insertion.
     */
    public synchronized void upsertCredential(String id, String title, String username, String plaintextPassword,
                                             String packageId, String domain, String appName) {
        if (id == null) return;
        SQLiteDatabase db = getWritableDatabase();
        ContentValues cv = new ContentValues();
        cv.put(COL_ID, id);
        cv.put(COL_TITLE, title != null ? title : "");
        cv.put(COL_USERNAME, username != null ? username : "");
        
        String encPass = VaultGuardKeystore.encrypt(plaintextPassword != null ? plaintextPassword : "");
        if (encPass == null) {
            android.util.Log.e("VaultGuardAutofill", "upsertCredential aborted: Keystore encryption returned null");
            return;
        }
        cv.put(COL_ENC_PASSWORD, encPass);
        cv.put(COL_PACKAGE_ID, packageId != null ? packageId.trim().toLowerCase() : "");
        cv.put(COL_DOMAIN, cleanDomain(domain));
        cv.put(COL_APP_NAME, appName != null ? appName.trim() : "");
        cv.put(COL_UPDATED_AT, System.currentTimeMillis());

        db.insertWithOnConflict(TABLE_CREDENTIALS, null, cv, SQLiteDatabase.CONFLICT_REPLACE);
    }

    private static boolean isTwoPartTld(String secondLast, String last) {
        if (secondLast == null || last == null || last.length() != 2) return false;
        return secondLast.equals("co") || secondLast.equals("com") || secondLast.equals("org") ||
               secondLast.equals("net") || secondLast.equals("gov") || secondLast.equals("edu") ||
               secondLast.equals("ac");
    }

    public static String cleanDomain(String urlOrDomain) {
        if (urlOrDomain == null || urlOrDomain.trim().isEmpty()) return "";
        String s = urlOrDomain.trim().toLowerCase();
        if (s.startsWith("https://")) s = s.substring(8);
        if (s.startsWith("http://")) s = s.substring(7);
        if (s.startsWith("www.")) s = s.substring(4);
        if (s.startsWith("m.")) s = s.substring(2);
        int slashIdx = s.indexOf('/');
        if (slashIdx >= 0) s = s.substring(0, slashIdx);
        int colonIdx = s.indexOf(':');
        if (colonIdx >= 0) s = s.substring(0, colonIdx);
        return s;
    }

    public static String extractRootDomain(String urlOrDomain) {
        String clean = cleanDomain(urlOrDomain);
        if (clean.isEmpty()) return "";
        String[] parts = clean.split("\\.");
        if (parts.length >= 3 && isTwoPartTld(parts[parts.length - 2], parts[parts.length - 1])) {
            return parts[parts.length - 3] + "." + parts[parts.length - 2] + "." + parts[parts.length - 1];
        }
        if (parts.length >= 2) {
            return parts[parts.length - 2] + "." + parts[parts.length - 1];
        }
        return clean;
    }

    private static String extractDomainCore(String domain) {
        String root = extractRootDomain(domain);
        if (root.isEmpty()) return "";
        int dotIdx = root.indexOf('.');
        return dotIdx > 0 ? root.substring(0, dotIdx) : "";
    }

    private static boolean packageHasSegment(String pkg, String token) {
        if (pkg == null || token == null || token.length() < 3) return false;
        for (String seg : pkg.split("\\.")) {
            if (seg.equals(token) || (seg.length() >= 4 && token.length() >= 4 && (seg.contains(token) || token.contains(seg)))) {
                if (!seg.equals("com") && !seg.equals("org") && !seg.equals("net") &&
                    !seg.equals("android") && !seg.equals("app") && !seg.equals("mobile")) {
                    return true;
                }
            }
        }
        return false;
    }

    /**
     * Finds credentials matching the target package or domain with smart aliasing and app isolation.
     */
    public synchronized List<CredentialRecord> getCredentialsForApp(String targetPackage, String targetDomain) {
        List<CredentialRecord> results = new ArrayList<>();
        SQLiteDatabase db = getReadableDatabase();

        String normalizedPkg = targetPackage != null ? targetPackage.trim().toLowerCase() : "";
        String cleanTargetDom = cleanDomain(targetDomain);
        String targetRootDom = extractRootDomain(targetDomain);

        if (normalizedPkg.isEmpty() && cleanTargetDom.isEmpty()) {
            return results;
        }

        Cursor cursor = db.query(TABLE_CREDENTIALS, null, null, null, null, null, COL_UPDATED_AT + " DESC");
        try {
            while (cursor != null && cursor.moveToNext()) {
                CredentialRecord rec = new CredentialRecord();
                rec.id = cursor.getString(cursor.getColumnIndexOrThrow(COL_ID));
                rec.title = cursor.getString(cursor.getColumnIndexOrThrow(COL_TITLE));
                rec.username = cursor.getString(cursor.getColumnIndexOrThrow(COL_USERNAME));
                String encPass = cursor.getString(cursor.getColumnIndexOrThrow(COL_ENC_PASSWORD));
                rec.password = VaultGuardKeystore.decrypt(encPass);
                rec.packageId = cursor.getString(cursor.getColumnIndexOrThrow(COL_PACKAGE_ID));
                rec.domain = cursor.getString(cursor.getColumnIndexOrThrow(COL_DOMAIN));
                rec.appName = cursor.getString(cursor.getColumnIndexOrThrow(COL_APP_NAME));
                rec.updatedAt = cursor.getLong(cursor.getColumnIndexOrThrow(COL_UPDATED_AT));

                if (isCredentialMatch(rec, normalizedPkg, cleanTargetDom, targetRootDom)) {
                    results.add(rec);
                }
            }
        } finally {
            if (cursor != null) cursor.close();
        }

        android.util.Log.i("VaultGuardAutofill", "getCredentialsForApp: targetPkg=" + normalizedPkg +
                ", targetDom=" + cleanTargetDom + " -> found " + results.size() + " matches");

        return results;
    }

    private boolean isCredentialMatch(CredentialRecord rec, String targetPkg, String cleanTargetDom, String targetRootDom) {
        String recPkg = rec.packageId != null ? rec.packageId.trim().toLowerCase() : "";
        String cleanRecDom = cleanDomain(rec.domain);
        String recRootDom = extractRootDomain(rec.domain);
        String recTitle = rec.title != null ? rec.title.trim().toLowerCase() : "";

        // 1. Direct package match
        if (!targetPkg.isEmpty() && !recPkg.isEmpty() && targetPkg.equals(recPkg)) {
            return true;
        }

        // 2. Google Family Matching (com.google.android.gms, com.google.android.gm, google.com, mail.google.com, accounts.google.com)
        boolean isTargetGoogle = targetPkg.equals("com.google.android.gms") ||
                                 targetPkg.equals("com.google.android.gm") ||
                                 targetPkg.equals("com.google.android.googlequicksearchbox") ||
                                 cleanTargetDom.contains("google.com") ||
                                 cleanTargetDom.contains("gmail.com");
        if (isTargetGoogle) {
            boolean isRecGoogle = recPkg.equals("com.google.android.gm") ||
                                  recPkg.equals("com.google.android.gms") ||
                                  cleanRecDom.contains("google.com") ||
                                  cleanRecDom.contains("gmail.com") ||
                                  recTitle.contains("gmail") ||
                                  recTitle.contains("google");
            if (isRecGoogle) return true;
        }

        // 3. Meta / Facebook Family Matching (com.facebook.katana, com.facebook.lite, com.facebook.orca, facebook.com)
        boolean isTargetFacebook = targetPkg.startsWith("com.facebook.") ||
                                   cleanTargetDom.contains("facebook.com") ||
                                   cleanTargetDom.contains("messenger.com");
        if (isTargetFacebook) {
            boolean isRecFacebook = recPkg.startsWith("com.facebook.") ||
                                    cleanRecDom.contains("facebook.com") ||
                                    cleanRecDom.contains("messenger.com") ||
                                    recTitle.contains("facebook") ||
                                    recTitle.contains("meta");
            if (isRecFacebook) return true;
        }

        // 3b. X / Twitter Aliasing (com.twitter.android <-> x.com / twitter.com)
        boolean isTargetTwitter = targetPkg.equals("com.twitter.android") ||
                                  targetRootDom.equals("x.com") ||
                                  targetRootDom.equals("twitter.com");
        if (isTargetTwitter) {
            boolean isRecTwitter = recPkg.equals("com.twitter.android") ||
                                   recRootDom.equals("x.com") ||
                                   recRootDom.equals("twitter.com");
            if (isRecTwitter) return true;
        }

        // 4. Exact domain match
        if (!cleanTargetDom.isEmpty() && !cleanRecDom.isEmpty() && cleanTargetDom.equals(cleanRecDom)) {
            return true;
        }

        // 5. Subdomain / Root domain match
        if (!targetRootDom.isEmpty() && !recRootDom.isEmpty() && targetRootDom.equals(recRootDom)) {
            return true;
        }

        // 6. Cross-match: Target package segment matches stored domain core (min 3 chars, avoids short TLD/single-char collisions)
        if (!targetPkg.isEmpty() && !cleanRecDom.isEmpty()) {
            String domainCore = extractDomainCore(cleanRecDom);
            if (packageHasSegment(targetPkg, domainCore)) {
                return true;
            }
        }

        // 7. Cross-match: Stored package segment matches target domain core
        if (!cleanTargetDom.isEmpty() && !recPkg.isEmpty()) {
            String domainCore = extractDomainCore(cleanTargetDom);
            if (packageHasSegment(recPkg, domainCore)) {
                return true;
            }
        }

        return false;
    }

    public synchronized CredentialRecord getCredentialById(String id) {
        if (id == null) return null;
        SQLiteDatabase db = getReadableDatabase();
        Cursor cursor = db.query(TABLE_CREDENTIALS, null, COL_ID + " = ?", new String[]{id}, null, null, null);
        try {
            if (cursor != null && cursor.moveToFirst()) {
                CredentialRecord rec = new CredentialRecord();
                rec.id = cursor.getString(cursor.getColumnIndexOrThrow(COL_ID));
                rec.title = cursor.getString(cursor.getColumnIndexOrThrow(COL_TITLE));
                rec.username = cursor.getString(cursor.getColumnIndexOrThrow(COL_USERNAME));
                String encPass = cursor.getString(cursor.getColumnIndexOrThrow(COL_ENC_PASSWORD));
                rec.password = VaultGuardKeystore.decrypt(encPass);
                rec.packageId = cursor.getString(cursor.getColumnIndexOrThrow(COL_PACKAGE_ID));
                rec.domain = cursor.getString(cursor.getColumnIndexOrThrow(COL_DOMAIN));
                rec.appName = cursor.getString(cursor.getColumnIndexOrThrow(COL_APP_NAME));
                rec.updatedAt = cursor.getLong(cursor.getColumnIndexOrThrow(COL_UPDATED_AT));
                return rec;
            }
        } finally {
            if (cursor != null) cursor.close();
        }
        return null;
    }

    public synchronized void deleteCredential(String id) {
        if (id == null) return;
        SQLiteDatabase db = getWritableDatabase();
        db.delete(TABLE_CREDENTIALS, COL_ID + " = ?", new String[]{id});
    }

    public static boolean isExcludedPackage(String packageId) {
        if (packageId == null || packageId.isEmpty()) return true;
        String p = packageId.toLowerCase();
        return p.contains("systemui") || p.contains("settings") || p.contains("keyguard") ||
               p.contains("lockscreen") || p.contains("screenlock") || p.contains("lockstar") ||
               p.contains("biometric") || p.contains("setupwizard") || p.contains("provision") ||
               p.contains("packageinstaller") || p.contains("permissioncontroller") ||
               p.contains("authenticator2") || p.equals("android") || p.startsWith("android.") ||
               p.startsWith("com.android.internal") ||
               p.equals("com.vaultguard.app");
    }

    /**
     * Records a pending AutoSave captured by the native AutoFillService.
     * Purges expired entries (older than 24 hours).
     */
    public synchronized String savePendingAutoSave(String packageId, String domain, String username, String plaintextPassword) {
        purgeExpiredPendingAutoSaves();

        String normalizedPkg = packageId != null ? packageId.trim().toLowerCase() : "";
        if (isExcludedPackage(normalizedPkg)) {
            return null;
        }

        SQLiteDatabase db = getWritableDatabase();
        String normalizedDom = cleanDomain(domain);
        String normalizedUser = username != null ? username.trim() : "";

        // Check if an identical pending autosave exists for this app/user
        String existingId = null;
        Cursor cursor = db.query(TABLE_PENDING, new String[]{COL_PENDING_ID},
                COL_PENDING_PACKAGE + " = ? AND " + COL_PENDING_USERNAME + " = ? AND " + COL_PENDING_STATUS + " = 'pending'",
                new String[]{normalizedPkg, normalizedUser}, null, null, null);
        try {
            if (cursor != null && cursor.moveToFirst()) {
                existingId = cursor.getString(cursor.getColumnIndexOrThrow(COL_PENDING_ID));
            }
        } finally {
            if (cursor != null) cursor.close();
        }

        String targetId = (existingId != null) ? existingId : UUID.randomUUID().toString();
        ContentValues cv = new ContentValues();
        cv.put(COL_PENDING_ID, targetId);
        cv.put(COL_PENDING_PACKAGE, normalizedPkg);
        cv.put(COL_PENDING_DOMAIN, normalizedDom);
        cv.put(COL_PENDING_USERNAME, normalizedUser);
        String encPendingPass = VaultGuardKeystore.encrypt(plaintextPassword != null ? plaintextPassword : "");
        if (encPendingPass == null) {
            return null;
        }
        cv.put(COL_PENDING_ENC_PASSWORD, encPendingPass);
        cv.put(COL_PENDING_CREATED_AT, System.currentTimeMillis());
        cv.put(COL_PENDING_STATUS, "pending");

        db.insertWithOnConflict(TABLE_PENDING, null, cv, SQLiteDatabase.CONFLICT_REPLACE);
        return targetId;
    }

    public synchronized List<PendingAutoSave> getPendingAutoSaves() {
        purgeExpiredPendingAutoSaves();
        List<PendingAutoSave> list = new ArrayList<>();
        SQLiteDatabase db = getReadableDatabase();

        Cursor cursor = db.query(TABLE_PENDING, null, COL_PENDING_STATUS + " = 'pending'",
                null, null, null, COL_PENDING_CREATED_AT + " DESC");
        try {
            while (cursor != null && cursor.moveToNext()) {
                String pkg = cursor.getString(cursor.getColumnIndexOrThrow(COL_PENDING_PACKAGE));
                if (isExcludedPackage(pkg)) {
                    continue;
                }
                PendingAutoSave item = new PendingAutoSave();
                item.id = cursor.getString(cursor.getColumnIndexOrThrow(COL_PENDING_ID));
                item.packageId = pkg;
                item.domain = cursor.getString(cursor.getColumnIndexOrThrow(COL_PENDING_DOMAIN));
                item.username = cursor.getString(cursor.getColumnIndexOrThrow(COL_PENDING_USERNAME));
                String encPass = cursor.getString(cursor.getColumnIndexOrThrow(COL_PENDING_ENC_PASSWORD));
                item.password = VaultGuardKeystore.decrypt(encPass);
                item.createdAt = cursor.getLong(cursor.getColumnIndexOrThrow(COL_PENDING_CREATED_AT));
                item.status = cursor.getString(cursor.getColumnIndexOrThrow(COL_PENDING_STATUS));
                list.add(item);
            }
        } finally {
            if (cursor != null) cursor.close();
        }
        return list;
    }

    public synchronized void resolvePendingAutoSave(String id, String status) {
        if (id == null) return;
        SQLiteDatabase db = getWritableDatabase();
        ContentValues cv = new ContentValues();
        cv.put(COL_PENDING_STATUS, status);
        db.update(TABLE_PENDING, cv, COL_PENDING_ID + " = ?", new String[]{id});
    }

    public synchronized void purgeExpiredPendingAutoSaves() {
        SQLiteDatabase db = getWritableDatabase();
        long threshold = System.currentTimeMillis() - PENDING_TTL_MS;
        db.delete(TABLE_PENDING, COL_PENDING_CREATED_AT + " < ?", new String[]{String.valueOf(threshold)});

        // Universal purge of any system lockscreen, settings, or keyguard entries
        db.delete(TABLE_PENDING,
                COL_PENDING_PACKAGE + " LIKE '%systemui%' OR " +
                COL_PENDING_PACKAGE + " LIKE '%settings%' OR " +
                COL_PENDING_PACKAGE + " LIKE '%keyguard%' OR " +
                COL_PENDING_PACKAGE + " LIKE '%lockscreen%' OR " +
                COL_PENDING_PACKAGE + " LIKE '%lockstar%' OR " +
                COL_PENDING_PACKAGE + " LIKE '%biometric%' OR " +
                COL_PENDING_PACKAGE + " LIKE '%setupwizard%' OR " +
                COL_PENDING_PACKAGE + " = 'android' OR " +
                COL_PENDING_PACKAGE + " = 'com.vaultguard.app'", null);
    }

    /**
     * Completely wipes all credentials and pending autosaves from native storage.
     */
    public synchronized void wipeAllData() {
        SQLiteDatabase db = getWritableDatabase();
        db.delete(TABLE_CREDENTIALS, null, null);
        db.delete(TABLE_PENDING, null, null);
        VaultGuardKeystore.deleteKey();
    }
}
