package com.ws.wsAgenticSecurityGateway.intent.model;

/**
 * A value the person typed in an earlier message of the same conversation, at the same door (build order step 75;
 * engine plan M11). A request keeps the values its person named in their earlier messages as context: never as values
 * it asks for. A step that would use one is shown to the person with it restated on its card ("you named this in an
 * earlier message"), and runs only once they approve; nothing earlier is ever used silently. Only values read from what
 * the person typed count: an earlier message read before typed text was marked gives none.
 *
 * @param value   the value as the request reader wrote it (for example a code)
 * @param request the id of the earlier request whose message named it
 * @param at      when that message was sent (epoch seconds): when the door received it, else when its request was made
 */
public record EarlierValue(String value, String request, long at) {

    public EarlierValue {
        if (value == null || value.isBlank() || request == null || request.isBlank() || at <= 0) {
            throw new IllegalArgumentException("an earlier value needs its value, its request and when it was sent");
        }
    }
}
