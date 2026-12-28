package dev.lighthop.mobile;

import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import java.security.KeyStore;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

public final class KeystoreBridge {
    private static final String ANDROID_KEYSTORE = "AndroidKeyStore";
    private static final String KEY_ALIAS = "dev.lighthop.mobile.master";
    private static final int GCM_IV_BYTES = 12;
    private static final int GCM_TAG_BITS = 128;

    private KeystoreBridge() {}

    public static SecretKey ensureMasterKey() {
        try {
            KeyStore ks = KeyStore.getInstance(ANDROID_KEYSTORE);
            ks.load(null);
            if (ks.containsAlias(KEY_ALIAS)) {
                KeyStore.Entry entry = ks.getEntry(KEY_ALIAS, null);
                if (entry instanceof KeyStore.SecretKeyEntry) {
                    return ((KeyStore.SecretKeyEntry) entry).getSecretKey();
                }
            }
            KeyGenerator kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE);
            KeyGenParameterSpec spec = new KeyGenParameterSpec.Builder(
                KEY_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build();
            kg.init(spec);
            return kg.generateKey();
        } catch (Exception e) {
            return null;
        }
    }

    public static byte[] wrapMasterKey(byte[] rawKey) {
        if (rawKey == null || rawKey.length != 32) {
            return null;
        }
        byte[] iv = null;
        byte[] ct = null;
        try {
            SecretKey key = ensureMasterKey();
            if (key == null) return null;
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, key);
            iv = cipher.getIV();
            ct = cipher.doFinal(rawKey);
            if (iv == null || iv.length != GCM_IV_BYTES) return null;
            byte[] out = new byte[GCM_IV_BYTES + ct.length];
            System.arraycopy(iv, 0, out, 0, GCM_IV_BYTES);
            System.arraycopy(ct, 0, out, GCM_IV_BYTES, ct.length);
            return out;
        } catch (Exception e) {
            return null;
        } finally {
            Arrays.fill(rawKey, (byte) 0);
            if (iv != null) Arrays.fill(iv, (byte) 0);
            if (ct != null) Arrays.fill(ct, (byte) 0);
        }
    }

    public static byte[] unwrapMasterKey(byte[] wrapped) {
        if (wrapped == null || wrapped.length <= GCM_IV_BYTES + 16) {
            return null;
        }
        byte[] plain = null;
        boolean returned = false;
        try {
            SecretKey key = ensureMasterKey();
            if (key == null) return null;
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            GCMParameterSpec spec = new GCMParameterSpec(GCM_TAG_BITS, wrapped, 0, GCM_IV_BYTES);
            cipher.init(Cipher.DECRYPT_MODE, key, spec);
            plain = cipher.doFinal(wrapped, GCM_IV_BYTES, wrapped.length - GCM_IV_BYTES);
            if (plain == null || plain.length == 0) return null;
            returned = true;
            return plain;
        } catch (Exception e) {
            return null;
        } finally {
            if (!returned && plain != null) Arrays.fill(plain, (byte) 0);
        }
    }
}
