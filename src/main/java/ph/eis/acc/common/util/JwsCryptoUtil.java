package ph.eis.acc.common.util;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.util.Base64;

// Nimbus JOSE imports for JWS signing
import com.nimbusds.jose.*;
import com.nimbusds.jose.crypto.RSASSASigner;

import java.security.KeyFactory;
import java.security.interfaces.RSAPrivateKey;
import java.security.spec.PKCS8EncodedKeySpec;

/**
 * AES class with original encrypt/decrypt methods
 * Also includes JWS signing and JWS-specific AES encryption methods
 */
public class JwsCryptoUtil {

    private static final String AES = "AES";
    private static final String TRANSFORMATION = "AES/CBC/PKCS5Padding";
    private static final String UTF_8 = "UTF-8";

    // ================================
    // Original AES methods (unchanged)
    // ================================
    public static String aesEncrypt(String content, String secretKey) throws Exception {
        if (secretKey.length() != 32) {
            throw new IllegalArgumentException("AES-256 key must be 32 bytes");
        }

        SecretKeySpec keySpec = new SecretKeySpec(secretKey.getBytes(UTF_8), AES);
        IvParameterSpec ivSpec = new IvParameterSpec(secretKey.substring(0, 16).getBytes(UTF_8));

        Cipher cipher = Cipher.getInstance(TRANSFORMATION);
        cipher.init(Cipher.ENCRYPT_MODE, keySpec, ivSpec);

        byte[] encryptedBytes = cipher.doFinal(content.getBytes(UTF_8));
        return Base64.getEncoder().encodeToString(encryptedBytes);
    }

    public static String aesDecrypt(String encryptedContent, String secretKey) throws Exception {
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

    // ================================
    // New JWS-specific signing method
    // ================================
    public static String signJws(String keyId, String privateKeyBase64, String jsonPayload) throws Exception {
        // Prepare JWS header
        JWSHeader header = new JWSHeader.Builder(JWSAlgorithm.RS256)
                .keyID(keyId)
                .type(JOSEObjectType.JWT)
                .build();

        // Prepare payload
        Payload payload = new Payload(jsonPayload);
        JWSObject jwsObject = new JWSObject(header, payload);

        // Decode private key
        byte[] decodedKey = Base64.getDecoder().decode(privateKeyBase64);
        RSAPrivateKey privateKey = (RSAPrivateKey) KeyFactory.getInstance("RSA")
                .generatePrivate(new PKCS8EncodedKeySpec(decodedKey));

        // Sign the JWS
        JWSSigner signer = new RSASSASigner(privateKey);
        jwsObject.sign(signer);

        return jwsObject.serialize(); // Compact JWS string
    }

    // ================================
    // New AES encryption method for JWS
    // ================================
    public static String encryptJws(String jwsString, String sessionKey) throws Exception {
        if (sessionKey.length() != 32) {
            throw new IllegalArgumentException("AES-256 session key must be 32 bytes");
        }

        SecretKeySpec keySpec = new SecretKeySpec(sessionKey.getBytes(UTF_8), AES);
        IvParameterSpec ivSpec = new IvParameterSpec(sessionKey.substring(0, 16).getBytes(UTF_8));

        Cipher cipher = Cipher.getInstance(TRANSFORMATION);
        cipher.init(Cipher.ENCRYPT_MODE, keySpec, ivSpec);

        byte[] encryptedBytes = cipher.doFinal(jwsString.getBytes(UTF_8));
        return Base64.getEncoder().encodeToString(encryptedBytes);
    }
}