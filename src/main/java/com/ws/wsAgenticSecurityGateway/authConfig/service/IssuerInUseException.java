package com.ws.wsAgenticSecurityGateway.authConfig.service;

/**
 * A tenant's sign-in settings name an issuer another tenant's settings already use. Each issuer belongs to one tenant,
 * so the gateway can always tell a sign-in's tenant; the save is refused (HTTP 409).
 */
public class IssuerInUseException extends RuntimeException {

    public static final String MESSAGE = "This sign-in issuer is already used by another tenant.";

    public IssuerInUseException() {
        super(MESSAGE);
    }
}
