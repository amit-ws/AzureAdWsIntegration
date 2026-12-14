package com.ws.wsAgenticSecurityGateway.intent.report;

import java.nio.charset.StandardCharsets;
import java.time.LocalDateTime;
import java.time.format.DateTimeParseException;
import java.util.Base64;
import java.util.Optional;
import java.util.UUID;

/**
 * Intent engine M0b step 10: where the next page of runs starts, as an opaque text for the page to send back: the
 * started time and id of the last run shown, base64url-encoded. Anything else is refused, never guessed at. The admin's
 * Runs list and the person's own My requests (build order step 24) page the same way.
 */
public final class RunCursor {

    public record Position(LocalDateTime startedAt, UUID id) {
    }

    private static final int MAX_LENGTH = 200;

    private RunCursor() {
    }

    public static String encode(LocalDateTime startedAt, UUID id) {
        String raw = startedAt + "|" + id;
        return Base64.getUrlEncoder().withoutPadding().encodeToString(raw.getBytes(StandardCharsets.UTF_8));
    }

    public static Optional<Position> decode(String cursor) {
        if (cursor == null || cursor.isEmpty() || cursor.length() > MAX_LENGTH) {
            return Optional.empty();
        }
        try {
            String raw = new String(Base64.getUrlDecoder().decode(cursor), StandardCharsets.UTF_8);
            int bar = raw.indexOf('|');
            if (bar <= 0 || bar != raw.lastIndexOf('|')) {
                return Optional.empty();
            }
            return Optional.of(new Position(LocalDateTime.parse(raw.substring(0, bar)),
                    UUID.fromString(raw.substring(bar + 1))));
        } catch (IllegalArgumentException | DateTimeParseException e) {
            return Optional.empty();
        }
    }
}
