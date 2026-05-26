package com.example.hmac.exception;

/**
 * Thrown when any step of HMAC authentication fails.
 * Carries a machine-readable error code for structured error responses.
 */
public class HmacAuthException extends RuntimeException {

    private final String errorCode;

    public HmacAuthException(String errorCode, String message) {
        super(message);
        this.errorCode = errorCode;
    }

    public String getErrorCode() {
        return errorCode;
    }
}
