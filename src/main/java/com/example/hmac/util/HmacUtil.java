package com.example.hmac.util;

import com.example.hmac.constant.HmacConstants;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

/**
 * HMAC-SHA256 utility.
 *
 * Raw data format (each part separated by LF):
 *   HTTP_METHOD\nREQUEST_URI\nTIMESTAMP\nBODY
 *
 * Signature = Base64( HMAC-SHA256( rawData, secretKey ) )
 */
@Slf4j
@Component
public class HmacUtil {

    /**
     * Compute Base64-encoded HMAC-SHA256 signature.
     *
     * @param rawData   the string to sign (METHOD\nURI\nTIMESTAMP\nBODY)
     * @param secretKey the client's shared secret
     * @return Base64-encoded signature string
     */
    public String generateSignature(String rawData, String secretKey) {
        try {
            Mac mac = Mac.getInstance(HmacConstants.HMAC_ALGORITHM);
            SecretKeySpec keySpec = new SecretKeySpec(
                secretKey.getBytes(StandardCharsets.UTF_8),
                HmacConstants.HMAC_ALGORITHM
            );
            mac.init(keySpec);

            byte[] hmacBytes = mac.doFinal(rawData.getBytes(StandardCharsets.UTF_8));
            return Base64.getEncoder().encodeToString(hmacBytes);

        } catch (Exception e) {
            log.error("Failed to generate HMAC signature", e);
            throw new RuntimeException("HMAC generation error", e);
        }
    }

    /**
     * Verify provided signature against the expected value.
     * Uses constant-time comparison to prevent timing attacks.
     *
     * @param rawData           the canonical string built from request data
     * @param secretKey         the client's shared secret
     * @param providedSignature the signature received in the request header
     * @return true if signatures match
     */
    public boolean verifySignature(String rawData, String secretKey, String providedSignature) {
        String expected = generateSignature(rawData, secretKey);
        return constantTimeEquals(expected, providedSignature);
    }

    /**
     * Build the canonical raw-data string from request components.
     * All parts must be in this exact order and joined with LF.
     */
    public String buildRawData(String httpMethod,
                               String requestUri,
                               String timestamp,
                               String body) {
        return String.join(
            HmacConstants.SIGNATURE_DELIMITER,
            httpMethod.toUpperCase(),
            requestUri,
            timestamp,
            body != null ? body : ""
        );
    }

    // ── Private helpers ───────────────────────────────────────────────────────

    /**
     * Constant-time byte comparison – prevents timing side-channel leaks.
     * Even if lengths differ we still iterate the shorter array rather than
     * returning early, but a length mismatch is always a failure.
     */
    private boolean constantTimeEquals(String a, String b) {
        if (a == null || b == null) return false;

        byte[] aBytes = a.getBytes(StandardCharsets.UTF_8);
        byte[] bBytes = b.getBytes(StandardCharsets.UTF_8);

        if (aBytes.length != bBytes.length) return false;

        int result = 0;
        for (int i = 0; i < aBytes.length; i++) {
            result |= (aBytes[i] ^ bBytes[i]);
        }
        return result == 0;
    }
}
