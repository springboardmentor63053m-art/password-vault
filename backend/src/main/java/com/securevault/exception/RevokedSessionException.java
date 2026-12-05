package com.securevault.exception;

/**
 * Exception indicating that a user session has been explicitly revoked.
 * This exception is used to differentiate revoked‑session errors from other
 * illegal argument cases so that the {@link GlobalExceptionHandler} can map
 * it to HTTP 401 Unauthorized.
 */
public class RevokedSessionException extends RuntimeException {
    public RevokedSessionException(String message) {
        super(message);
    }
}
