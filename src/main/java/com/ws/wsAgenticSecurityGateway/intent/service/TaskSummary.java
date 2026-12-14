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
 * owner's email or a recipient's address. Company codes are shown only when they have a code's shape; others are only
 * counted. A side is shown only when it is BUY or SELL, a quantity only when it is a plain whole number.
 */
final class TaskSummary {

    /**
     * At most this many targets are listed by name in a summary, the rest only counted. One number for every
     * summary (the person's own view and the recorded one), so each screen words the same request the same way.
     */
    static final int LISTED_MOST = 10;

    private static final Pattern WHOLE_NUMBER = Pattern.compile("[1-9][0-9]{0,8}");
    private static final Set<String> SELF = Set.of("me", "myself");

    private TaskSummary() {
    }

    /**
     * @param spec          the verified typed task
     * @param ownerEmail    the task owner's email from the verified task, to recognise "send it to me"; may be null
     * @param iat           when the task was created (epoch seconds)
     * @param exp           when it ends (epoch seconds)
     * @param tickerShaped  whether a value may be shown as a company code
     * @param maxCompanies  at most this many codes are listed; the rest are counted
     * @param openLimit     how many companies an open or fallback task may look up
     */
    static Map<String, Object> of(TaskSpec spec, String ownerEmail, long iat, long exp,
                                  Predicate<String> tickerShaped, int maxCompanies, int openLimit) {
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
            if (shown.size() < maxCompanies && tickerShaped.test(v)) {
                shown.add(v);
            } else {
                more++;
            }
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("kind", spec.mode() == TaskMode.WRITE ? "order" : "research");
        out.put("companies", shown);
        out.put("moreCompanies", more);
        out.put("open", open);
        out.put("openLimit", open ? openLimit : null);
        out.put("fallback", fallback);
        boolean order = spec.mode() == TaskMode.WRITE;
        out.put("side", order ? side(spec.side()) : null);
        out.put("quantity", order ? quantity(spec.quantity()) : null);
        out.put("send", spec.sendAsked() ? Map.of("to", recipient(spec.recipient(), ownerEmail)) : null);
        out.put("createdAt", Instant.ofEpochSecond(iat).toString());
        out.put("expiresAt", Instant.ofEpochSecond(exp).toString());
        return out;
    }

    private static String side(TaskSlot slot) {
        String v = slot != null && slot.value() != null ? slot.value().trim().toUpperCase(Locale.ROOT) : null;
        return "BUY".equals(v) || "SELL".equals(v) ? v : null;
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
