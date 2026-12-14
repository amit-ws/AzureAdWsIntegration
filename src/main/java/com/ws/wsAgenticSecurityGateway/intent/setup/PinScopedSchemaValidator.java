package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin.Pins;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin.Rfc8785;
import io.modelcontextprotocol.spec.DefaultJsonSchemaValidator;

import java.util.Map;

/**
 * The MCP library's own output-shape check (engine M2, design 5.9), with its compiled shapes kept by the digest of each
 * shape's standard form. The library keys them by the shape's $id or its hash code, so two different shapes could
 * share one compiled shape; by digest they never do. At most {@value #CACHE_MOST} compiled shapes are kept: past that
 * the cache starts again.
 * <p>
 * The library's own reading of a shape applies: with no additionalProperties at the top, it adds false, which is
 * stricter than the JSON Schema standard (an answer with extra top-level fields counts as not matching).
 */
final class PinScopedSchemaValidator extends DefaultJsonSchemaValidator {

    /** The most compiled shapes kept. */
    static final int CACHE_MOST = 256;

    /** The start of the library's answer when the structured answer doesn't match (checked by a test). */
    static final String NOT_MATCHING = "Validation failed:";

    private static final ObjectMapper JSON = new ObjectMapper();

    /** The digest of a shape's standard form: the key its compiled form is kept under. */
    static String digest(Map<String, Object> schema) {
        return Pins.s256(Rfc8785.bytes(JSON.valueToTree(schema)));
    }

    @Override
    protected String generateCacheKey(Map<String, Object> schema) {
        return digest(schema);
    }

    /** The library's check, with the cache kept within its bound. */
    ValidationResponse check(Map<String, Object> schema, Map<String, Object> structured) {
        if (getCacheSize() >= CACHE_MOST) {
            clearCache();
        }
        return validate(schema, structured);
    }
}
