package com.ws.wsAgenticSecurityGateway.audit.service;

import com.fasterxml.jackson.core.JsonGenerator;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.JsonSerializer;
import com.fasterxml.jackson.databind.SerializerProvider;

import java.io.IOException;

/**
 * Writes a record's payload for an admin page with every call input hidden (build order step 58). Records written since
 * step 58 already keep their inputs hidden, and they're written as they are; a record kept before then is hidden the
 * same way as it's read, without a match (its values were never fingerprinted). The stored row is never changed: it's
 * chained as it was written (build order step 57).
 */
public class HiddenInputsSerializer extends JsonSerializer<JsonNode> {

    @Override
    public void serialize(JsonNode value, JsonGenerator gen, SerializerProvider serializers) throws IOException {
        gen.writeTree(RecordInputs.mask(value, null, null));
    }
}
