package ru.opendeg.qrpass.platform

import android.content.Context
import android.content.SharedPreferences
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import kotlinx.serialization.encodeToString
import ru.opendeg.qrpass.core.PassStateSnapshot
import ru.opendeg.qrpass.core.QrPayloadCrypto
import ru.opendeg.qrpass.core.RevocationPolicy
import ru.opendeg.qrpass.core.UserProfile

class SecureLocalStore(context: Context) {
    private val prefs: SharedPreferences = createPrefs(context.applicationContext)
    private val json = QrPayloadCrypto.json

    fun getUserProfile(): UserProfile? {
        val raw = prefs.getString(KEY_USER_PROFILE, null) ?: return null
        return runCatching { json.decodeFromString<UserProfile>(raw) }.getOrNull()
    }

    fun saveUserProfile(profile: UserProfile) {
        prefs.edit().putString(KEY_USER_PROFILE, json.encodeToString(profile)).apply()
    }

    fun clearUserProfile() {
        prefs.edit().remove(KEY_USER_PROFILE).apply()
    }

    fun isLoggedIn(): Boolean = prefs.getBoolean(KEY_IS_LOGGED_IN, false)

    fun setLoggedIn(loggedIn: Boolean) {
        prefs.edit().putBoolean(KEY_IS_LOGGED_IN, loggedIn).apply()
    }

    fun getPassState(): PassStateSnapshot {
        val raw = prefs.getString(KEY_PASS_STATE, null)
        if (raw != null) {
            val decoded = runCatching { json.decodeFromString<PassStateSnapshot>(raw) }.getOrNull()
            if (decoded != null) return decoded
        }
        val initial = RevocationPolicy.initialSnapshot()
        savePassState(initial)
        return initial
    }

    fun savePassState(state: PassStateSnapshot) {
        prefs.edit().putString(KEY_PASS_STATE, json.encodeToString(state)).apply()
    }

    fun getOrCreateInstallSalt(): String {
        val existing = prefs.getString(KEY_INSTALL_SALT, null)
        if (!existing.isNullOrBlank()) return existing
        val created = QrPayloadCrypto.randomBytesHex(16)
        prefs.edit().putString(KEY_INSTALL_SALT, created).apply()
        return created
    }

    fun getScannedSessionTokens(): Set<String> {
        return prefs.getStringSet(KEY_SCANNED_TOKENS, emptySet())?.toSet() ?: emptySet()
    }

    fun markSessionTokenScanned(tokenHex: String) {
        val current = getScannedSessionTokens().toMutableSet()
        current.add(tokenHex.lowercase())
        // Keep bounded history
        val trimmed = if (current.size > 500) current.toList().takeLast(500).toSet() else current
        prefs.edit().putStringSet(KEY_SCANNED_TOKENS, trimmed).apply()
    }

    private fun createPrefs(context: Context): SharedPreferences {
        return runCatching {
            val masterKey = MasterKey.Builder(context)
                .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
                .build()
            EncryptedSharedPreferences.create(
                context,
                FILE_NAME,
                masterKey,
                EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
                EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
            )
        }.getOrElse {
            context.getSharedPreferences(FILE_NAME, Context.MODE_PRIVATE)
        }
    }

    companion object {
        private const val FILE_NAME = "eqr_secure_store"
        private const val KEY_USER_PROFILE = "user_profile"
        private const val KEY_IS_LOGGED_IN = "is_logged_in"
        private const val KEY_PASS_STATE = "pass_state"
        private const val KEY_INSTALL_SALT = "install_salt"
        private const val KEY_SCANNED_TOKENS = "scanned_tokens"
    }
}
