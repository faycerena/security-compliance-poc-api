package ph.eis.acc.common.util;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.util.Base64;

public class AES {

    private static final String AES = "AES";
    private static final String TRANSFORMATION = "AES/CBC/PKCS5Padding";
    private static final String UTF_8 = "UTF-8";

    /**
     * Encrypt plaintext using AES-256-CBC for BIR EIS compliance.
     * Uses first 16 bytes of secretKey as IV.
     *
     * @param content   Plaintext to encrypt
     * @param secretKey 32-byte AES key
     * @return Base64 encoded ciphertext
     * @throws Exception
     */
    public static String encrypt(String content, String secretKey) throws Exception {
        if (secretKey.length() != 32) {
            throw new IllegalArgumentException("AES-256 key must be 32 bytes");
        }

        // AES key
        SecretKeySpec keySpec = new SecretKeySpec(secretKey.getBytes(UTF_8), AES);

        // IV = first 16 bytes of key
        IvParameterSpec ivSpec = new IvParameterSpec(secretKey.substring(0, 16).getBytes(UTF_8));

        // Initialize cipher
        Cipher cipher = Cipher.getInstance(TRANSFORMATION);
        cipher.init(Cipher.ENCRYPT_MODE, keySpec, ivSpec);

        // Encrypt
        byte[] encryptedBytes = cipher.doFinal(content.getBytes(UTF_8));

        // Base64 encode ciphertext (no IV prepended)
        return Base64.getEncoder().encodeToString(encryptedBytes);
    }

    /**
     * Decrypt Base64 AES-256-CBC payload with IV = first 16 bytes of key
     *
     * @param encryptedContent Base64 encoded ciphertext
     * @param secretKey        32-byte AES key
     * @return plaintext
     * @throws Exception
     */
    public static String decrypt(String encryptedContent, String secretKey) throws Exception {
        if (secretKey.length() != 32) {
            throw new IllegalArgumentException("AES-256 key must be 32 bytes");
        }

        SecretKeySpec keySpec = new SecretKeySpec(secretKey.getBytes(UTF_8), AES);
        IvParameterSpec ivSpec = new IvParameterSpec(secretKey.substring(0, 16).getBytes(UTF_8));

        Cipher cipher = Cipher.getInstance(TRANSFORMATION);
        cipher.init(Cipher.DECRYPT_MODE, keySpec, ivSpec);

        byte[] decoded = Base64.getDecoder().decode(encryptedContent);
        byte[] decrypted = cipher.doFinal(decoded);

        return new String(decrypted, UTF_8);
    }
}