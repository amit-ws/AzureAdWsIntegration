package com.ws.azureAdIntegration.util;

import com.ws.wsAgenticSecurityGateway.common.crypto.SecretCryptoService;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * Hands {@link EncryptionUtil} the gateway's key service at start (build order step 58), with the older key when its
 * read-only setting is set. A setting that can't be an AES key stops the start.
 */
@Component
public class EncryptionUtilSetup {

    public EncryptionUtilSetup(SecretCryptoService crypto,
                               @Value("${ws.gateway.azure-legacy-encryption.key:}") String legacySetting) {
        EncryptionUtil.use(crypto, legacySetting);
    }
}
