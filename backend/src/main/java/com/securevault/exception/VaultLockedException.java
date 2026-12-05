package com.securevault.exception;

import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.ResponseStatus;

@ResponseStatus(HttpStatus.LOCKED)
public class VaultLockedException extends RuntimeException {
    public VaultLockedException(String message) {
        super(message);
    }
}
