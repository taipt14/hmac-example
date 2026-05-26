package com.example.hmac.constant;

/**
 * Shared constants for HMAC authentication.
 * All header names must match exactly between client and server.
 */
public final class HmacConstants {

    private HmacConstants() {}

    // ── HTTP Headers ──────────────────────────────────────────────────────────
    public static final String HEADER_CLIENT_ID  = "x-client-id";
    public static final String HEADER_TIMESTAMP  = "x-timestamp";
    public static final String HEADER_SIGNATURE  = "x-signature";

    // ── Crypto ────────────────────────────────────────────────────────────────
    public static final String HMAC_ALGORITHM    = "HmacSHA256";

    // ── Signature format ──────────────────────────────────────────────────────
    // Raw data = METHOD \n URI \n TIMESTAMP \n BODY
    public static final String SIGNATURE_DELIMITER = "\n";
}
