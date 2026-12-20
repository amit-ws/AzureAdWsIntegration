package com.ws.wsAgenticSecurityGateway.authConfig.service;

/**
 * Sign-in settings name a machine-account prefix that isn't the start of a plain user name (build order step 53). The
 * gateway checks it itself before saving, so a bad prefix can never reach the approval check; the save is refused
 * (HTTP 400) and nothing changes.
 */
public class MachineAccountPrefixException extends RuntimeException {

    public static final String MESSAGE =
            "The machine account prefix may use letters, digits, '.', '_', '@' and '-', up to 64 of them.";

    public MachineAccountPrefixException() {
        super(MESSAGE);
    }
}
