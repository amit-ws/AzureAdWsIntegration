package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.intent.model.CaptureMethod;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskMode;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSlot;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSpec;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskTarget;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.Predicate;
import java.util.regex.Pattern;

/**
 * The captured task in safe, plain pieces for screens (intent-authZ MVP, piece 13): the person's own chat and the
 * dashboard's task card. Never the person's words, offsets into them, capture internals (model, fallback cause), the
 * owner's email or a recipient's address. Values are listed only when they have a code's shape; others are only
 * counted. A change's direction is shown only as a code (as a config pack names its directions), a quantity only when
 * it is a plain whole number.
 *
 * <p>Format 2 (build order step 54) names its pieces in the engine's own words: the request's kind ("read" or
 * "change"), the values it names and a change's direction. People read a request as one line the gateway words from
 * the door's wording ({@link RequestLines}); a summary kept before step 54 (format 1) has no line from the gateway, and
 * the screens word it as they did before.
 */
final class TaskSummary {

    /**
     * At most this many values are listed by name in a summary, the rest only counted. One number for every summary
     * (the person's own view and the recorded one), so each screen words the same request the same way.
     */
    static final int LISTED_MOST = 10;

    // The summary's pieces (format 2), as every reader of a summary reads them.
    static final String KIND = "kind";
    static final String READ = "read";
    static final String CHANGE = "change";
    static final String NAMED = "named";
    static final String MORE_NAMED = "moreNamed";
    static final String OPEN = "open";
    static final String OPEN_LIMIT = "openLimit";
    static final String FALLBACK = "fallback";
    static final String DIRECTION = "direction";
    static final String QUANTITY = "quantity";
    static final String SEND = "send";
    static final String TO = "to";

    /** A direction as a config pack names one: a code. */
    static final Pattern DIRECTION_CODE = Pattern.compile("[A-Z][A-Z0-9_]{0,19}");

    private static final Pattern WHOLE_NUMBER = Pattern.compile("[1-9][0-9]{0,8}");
    private static final Set<String> SELF = Set.of("me", "myself");

    private TaskSummary() {
    }

    /**
     * @param spec        the verified typed task
     * @param ownerEmail  the task owner's email from the verified task, to recognise "send it to me"; may be null
     * @param iat         when the task was created (epoch seconds)
     * @param exp         when it ends (epoch seconds)
     * @param codeShaped  whether a value may be listed by name
     * @param listedMost  at most this many values are listed; the rest are counted
     * @param openLimit   how many values an open or fallback task may look up
     */
    static Map<String, Object> of(TaskSpec spec, String ownerEmail, long iat, long exp,
                                  Predicate<String> codeShaped, int listedMost, int openLimit) {
        boolean fallback = spec.capture() != null && spec.capture().method() == CaptureMethod.FALLBACK;
        boolean open = spec.open() || fallback;

        Set<String> all = new LinkedHashSet<>();
        if (spec.targets() != null) {
            for (TaskTarget t : spec.targets()) {
                if (t != null && t.value() != null && !t.value().isBlank()) {
                    all.add(t.value().trim().toUpperCase(Locale.ROOT));
                }
            }
        }
        List<String> shown = new ArrayList<>();
        int more = 0;
        for (String v : all) {
            if (shown.size() < listedMost && codeShaped.test(v)) {
                shown.add(v);
            } else {
                more++;
            }
        }

        boolean change = spec.mode() == TaskMode.WRITE;
        Map<String, Object> out = new LinkedHashMap<>();
        out.put(KIND, change ? CHANGE : READ);
        out.put(NAMED, shown);
        out.put(MORE_NAMED, more);
        out.put(OPEN, open);
        out.put(OPEN_LIMIT, open ? openLimit : null);
        out.put(FALLBACK, fallback);
        out.put(DIRECTION, change ? direction(spec.side()) : null);
        out.put(QUANTITY, change ? quantity(spec.quantity()) : null);
        out.put(SEND, spec.sendAsked() ? Map.of(TO, recipient(spec.recipient(), ownerEmail)) : null);
        out.put("createdAt", Instant.ofEpochSecond(iat).toString());
        out.put("expiresAt", Instant.ofEpochSecond(exp).toString());
        return out;
    }

    private static String direction(TaskSlot slot) {
        String v = slot != null && slot.value() != null ? slot.value().trim().toUpperCase(Locale.ROOT) : null;
        return v != null && DIRECTION_CODE.matcher(v).matches() ? v : null;
    }
    private static String quantity(TaskSlot slot) {
        String v = slot != null && slot.value() != null ? slot.value().trim() : null;
        return v != null && WHOLE_NUMBER.matcher(v).matches() ? v : null;
    }

    /** "you" (the person themselves), "named" (any other address, never shown) or "unnamed". */
    private static String recipient(TaskSlot slot, String ownerEmail) {
        String v = slot != null && slot.value() != null ? slot.value().trim() : "";
        if (v.isEmpty()) {
            return "unnamed";
        }
        return isOwner(v, ownerEmail) ? "you" : "named";
    }

    /**
     * Whether a recipient is the person who asked: "me" or "myself", or their own email (ignoring case and spaces).
     * One rule for every screen, so the request box and an approval card say "you" for the same recipients.
     */
    static boolean isOwner(String recipient, String ownerEmail) {
        String v = recipient != null ? recipient.trim() : "";
        return !v.isEmpty() && (SELF.contains(v.toLowerCase(Locale.ROOT))
                || (ownerEmail != null && !ownerEmail.isBlank() && v.equalsIgnoreCase(ownerEmail.trim())));
    }
}
