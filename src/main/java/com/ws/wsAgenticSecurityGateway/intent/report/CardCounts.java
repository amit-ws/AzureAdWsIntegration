package com.ws.wsAgenticSecurityGateway.intent.report;

import com.ws.wsAgenticSecurityGateway.intent.model.HoldCard;
import com.ws.wsAgenticSecurityGateway.intent.repository.IntentCardRepository;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.math.BigDecimal;
import java.math.RoundingMode;
import java.time.Clock;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * Build order step 115: how many cards requests ask of their people, so an admin sees whether the checks ask too often.
 * Counted from the kept cards as the person saw them ({@link IntentCardRepository}): for each request on the Runs list,
 * and over a whole list by what its requests ask for and by why a card was asked. Counts only: nothing here decides
 * anything or shows what a card was about.
 */
@Service
public class CardCounts {

    /** How a card ended, or that it still waits. */
    public enum Answer { APPROVED, DECLINED, UNANSWERED, CLOSED, WAITING }

    /**
     * One card a request asked its person.
     *
     * @param hold   one of its holds (a card of values to add may have several)
     * @param reason why it was asked; null for a reason this gateway doesn't know
     */
    public record Card(UUID hold, HoldCard reason, Answer answer) {
    }

    static final String ACT = "act";
    static final String LOOK = "look";
    static final String UNREAD = "unread";

    private final IntentCardRepository cards;
    private final Clock clock;

    @Autowired
    public CardCounts(IntentCardRepository cards) {
        this(cards, Clock.systemUTC());
    }

    CardCounts(IntentCardRepository cards, Clock clock) {
        this.cards = cards;
        this.clock = clock;
    }

    /** The cards of each of these requests (by task) in one tenant, oldest first; a request that asked none isn't in it. */
    @Transactional(readOnly = true, timeout = 5)
    public Map<UUID, List<Card>> of(String tenant, Collection<UUID> tasks) {
        Map<UUID, List<Card>> out = new HashMap<>();
        if (tenant == null || tasks == null || tasks.isEmpty()) {
            return out;
        }
        for (Object[] row : cards.cardsOf(tenant, tasks, now())) {
            out.computeIfAbsent(UUID.fromString(String.valueOf(row[0])), k -> new ArrayList<>())
                    .add(new Card(UUID.fromString(String.valueOf(row[1])), reason(row[2]),
                            Answer.valueOf(String.valueOf(row[3]).toUpperCase(Locale.ROOT))));
        }
        return out;
    }

    /**
     * The cards the requests of one tenant's run list asked: the list's range and filters, every page of it, and only
     * requests that started with intent checks on. By what the requests ask for, in all, and by why a card was asked.
     */
    @Transactional(readOnly = true, timeout = 10)
    public Map<String, Object> summary(String tenant, LocalDateTime fromUtc, LocalDateTime toUtc, RunFilter filter) {
        RunFilter f = filter != null ? filter : RunFilter.NONE;
        LocalDateTime now = now();
        Map<String, long[]> byAsk = new HashMap<>();
        for (Object[] row : cards.perRequest(tenant, fromUtc, toUtc, f.door(), f.person(), f.state(), f.agent(),
                f.tool(), f.outcome(), f.conversation(), now)) {
            byAsk.put(String.valueOf(row[0]), numbers(row, 4));
        }
        List<Map<String, Object>> requests = new ArrayList<>();
        long[] all = new long[4];
        for (String asks : List.of(ACT, LOOK, UNREAD)) {
            long[] n = byAsk.getOrDefault(asks, new long[4]);
            for (int i = 0; i < 3; i++) {
                all[i] += n[i];
            }
            all[3] = Math.max(all[3], n[3]);
            if (n[0] > 0 || !UNREAD.equals(asks)) {
                requests.add(requestRow(asks, RunTexts.asksFor(asks), n));
            }
        }
        List<Map<String, Object>> reasons = new ArrayList<>();
        for (Object[] row : cards.perReason(tenant, fromUtc, toUtc, f.door(), f.person(), f.state(), f.agent(),
                f.tool(), f.outcome(), f.conversation(), now)) {
            long[] n = numbers(row, 6);
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("card", String.valueOf(row[0]));
            m.put("label", label(reason(row[0])));
            m.put("cards", n[0]);
            m.put("approved", n[1]);
            m.put("declined", n[2]);
            m.put("unanswered", n[3]);
            m.put("closed", n[4]);
            m.put("waiting", n[5]);
            reasons.add(m);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("requests", requests);
        out.put("total", requestRow("all", RunTexts.asksFor("all"), all));
        out.put("reasons", reasons);
        return out;
    }

    private static Map<String, Object> requestRow(String asks, String label, long[] n) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("asks", asks);
        m.put("label", label);
        m.put("requests", n[0]);
        m.put("asked", n[1]);
        m.put("cards", n[2]);
        m.put("average", average(n[2], n[0]));
        m.put("most", n[3]);
        return m;
    }

    /** Cards for each request on average, to two places; null when there is no request. */
    public static BigDecimal average(long cards, long requests) {
        return requests <= 0 ? null
                : BigDecimal.valueOf(cards).divide(BigDecimal.valueOf(requests), 2, RoundingMode.HALF_UP);
    }

    /** Why a card was asked, in an admin's words. */
    public static String label(HoldCard reason) {
        return reason != null ? reason.adminLabel() : RunTexts.ANOTHER_REASON;
    }

    private static HoldCard reason(Object value) {
        try {
            return HoldCard.valueOf(String.valueOf(value));
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static long[] numbers(Object[] row, int count) {
        long[] out = new long[count];
        for (int i = 0; i < count; i++) {
            out[i] = i + 1 < row.length && row[i + 1] instanceof Number n ? n.longValue() : 0L;
        }
        return out;
    }

    private LocalDateTime now() {
        return LocalDateTime.ofInstant(clock.instant(), ZoneOffset.UTC);
    }
}
