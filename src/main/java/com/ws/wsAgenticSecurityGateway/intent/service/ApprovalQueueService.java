package com.ws.wsAgenticSecurityGateway.intent.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.agentRegistry.entity.GatewayAgentEntity;
import com.ws.wsAgenticSecurityGateway.agentRegistry.entity.GatewayHumanUserEntity;
import com.ws.wsAgenticSecurityGateway.agentRegistry.repository.GatewayAgentRepository;
import com.ws.wsAgenticSecurityGateway.agentRegistry.repository.GatewayHumanUserRepository;
import com.ws.wsAgenticSecurityGateway.intent.entity.IntentHoldEntity;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldCard;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldCheck;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldEnvelope;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldKind;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldStatus;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredHold;
import com.ws.wsAgenticSecurityGateway.intent.repository.IntentHoldRepository;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeSet;
import java.util.UUID;
import java.util.function.Function;

/**
 * The cards waiting for people across a tenant, as a gateway admin sees them (engine plan, section 19 step 12):
 * who each is waiting for, which agent asked, which tool, what kind of card, how long it has waited and when it
 * expires; the cards that ended in the last day; and how many ended expired, declined or withdrawn each day, so cards
 * that keep expiring or being declined stand out. An admin never sees an input's value: a card lists the names of its
 * inputs only. Never the person's words, never a result.
 * <p>Every card shown is checked against its seal first. One whose record was changed after it was made is listed with
 * a note and nothing read from it, so a changed record is seen rather than hidden.
 */
@Slf4j
@Service
public class ApprovalQueueService {

    static final int MAX_WAITING = 200;
    static final int MAX_RECENT = 50;
    static final Duration RECENT_WINDOW = Duration.ofHours(24);
    /** How many days of ended cards are counted, today included. */
    static final int DAYS = 14;
    static final int MAX_TOOLS = 10;
    /** The length of one counting slot, in seconds (see IntentHoldRepository.endedPerSlot). */
    static final long SLOT_SECONDS = 900;

    static final String CHANGED_NOTE = "This card's record was changed after it was made, so it can't be approved "
            + "and nothing is read from it.";
    static final String UNKNOWN_PERSON = "Unknown person";
    static final String UNKNOWN_AGENT = "Unknown agent";

    private static final ObjectMapper JSON = new ObjectMapper();

    private final IntentHoldRepository holds;
    private final HoldStore store;
    private final GatewayHumanUserRepository people;
    private final GatewayAgentRepository agents;

    public ApprovalQueueService(IntentHoldRepository holds, HoldStore store, GatewayHumanUserRepository people,
                                GatewayAgentRepository agents) {
        this.holds = holds;
        this.store = store;
        this.people = people;
        this.agents = agents;
    }

    /** The tenant's waiting cards, soonest to expire first, and how many wait in all. */
    public Map<String, Object> waiting(String tenant, Instant now) {
        return waiting(tenant, now, new Names(tenant));
    }

    private Map<String, Object> waiting(String tenant, Instant now, Names names) {
        LocalDateTime at = utc(now);
        List<Map<String, Object>> cards = new ArrayList<>();
        for (IntentHoldEntity row : holds.findTop200ByWsTenantNameAndStatusAndExpiresAtAfterOrderByExpiresAtAsc(
                tenant, HoldStatus.PENDING.name(), at)) {
            Map<String, Object> card = waitingCard(row, names, now);
            if (card != null) {
                cards.add(card);
            }
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("now", now.toString());
        body.put("total", Math.max(cards.size(), holds.countByWsTenantNameAndStatusAndExpiresAtAfter(
                tenant, HoldStatus.PENDING.name(), at)));
        body.put("shown", cards.size());
        body.put("waiting", cards);
        return body;
    }

    /**
     * Everything on the admin's list: the waiting cards, the cards that ended in the last day, and the cards that ended
     * expired, declined or withdrawn per day in {@code zone} for the last {@link #DAYS} days and per tool.
     */
    public Map<String, Object> overview(String tenant, ZoneId zone, Instant now) {
        Names names = new Names(tenant);
        Map<String, Object> body = waiting(tenant, now, names);
        List<Map<String, Object>> recent = recent(tenant, names, now);
        body.put("recent", recent);
        // The list holds the newest MAX_RECENT; the count says how many there were, so a long day isn't under-reported.
        body.put("recentTotal", Math.max(recent.size(), holds.countByWsTenantNameAndStatusChangedAtAfter(
                tenant, utc(now.minus(RECENT_WINDOW)))));
        Instant since = now.atZone(zone).toLocalDate().minusDays(DAYS - 1L).atStartOfDay(zone).toInstant();
        body.put("ended", ended(tenant, zone, since, now));
        return body;
    }

    // ── Waiting ──────────────────────────────────────────────────────────────────────────────────────────

    private Map<String, Object> waitingCard(IntentHoldEntity row, Names names, Instant now) {
        HoldCheck check;
        try {
            check = store.check(row);
        } catch (RuntimeException e) {
            log.warn("Approval list: couldn't check hold {} ({})", row.getId(), e.getClass().getSimpleName());
            check = HoldCheck.of(HoldCheck.Result.EDITED);
        }
        if (check.result() == HoldCheck.Result.NONE) {
            return null;
        }
        if (!check.isValid()) {
            return changedCard(row, now);
        }
        StoredHold h = check.hold();
        if (!h.pendingAt(now)) {
            return null;
        }
        HoldEnvelope env = h.envelope();
        Map<String, Object> card = described(h, env, names);
        // The card's stored reason isn't sent: it's written to the person, and the card's kind already says it.
        card.put("inputs", inputNames(check, row));
        // A value to add raises the allowance, so it never says the allowance was used (build order step 69).
        card.put("signals", signals(env.flags(), h.kind() != HoldKind.CALL));
        Instant heldAt = Instant.ofEpochSecond(env.iat());
        Instant expiresAt = Instant.ofEpochSecond(env.exp());
        card.put("heldAt", heldAt.toString());
        card.put("expiresAt", expiresAt.toString());
        card.put("waitedSeconds", Math.max(0, Duration.between(heldAt, now).getSeconds()));
        card.put("leftSeconds", Math.max(0, Duration.between(now, expiresAt).getSeconds()));
        card.put("intact", true);
        return card;
    }

    /** A card whose record no longer matches its seal: its reference, its times as stored, and the note. */
    private static Map<String, Object> changedCard(IntentHoldEntity row, Instant now) {
        Map<String, Object> card = new LinkedHashMap<>();
        card.put("id", row.getId().toString());
        card.put("ref", ApprovalService.ref(row.getId()));
        card.put("intact", false);
        card.put("note", CHANGED_NOTE);
        if (row.getExpiresAt() != null) {
            Instant expiresAt = row.getExpiresAt().toInstant(ZoneOffset.UTC);
            card.put("expiresAt", expiresAt.toString());
            card.put("leftSeconds", Math.max(0, Duration.between(now, expiresAt).getSeconds()));
        }
        return card;
    }

    /** What a card is about: who it waits for, the agent, the tool and the kind of card. Read from the seal. */
    private Map<String, Object> described(StoredHold h, HoldEnvelope env, Names names) {
        Map<String, Object> tool = new LinkedHashMap<>();
        tool.put("name", env.capability().publicName());
        tool.put("service", env.capability().server());
        tool.put("action", env.capability().original());
        Map<String, Object> card = new LinkedHashMap<>();
        card.put("id", h.id().toString());
        card.put("ref", ApprovalService.ref(h.id()));
        card.put("kind", ApprovalService.kindWord(h.kind()));
        card.put("card", cardLabel(h.card()));
        Person person = names.person(env.owner() != null ? env.owner().sub() : null);
        card.put("person", person.name());
        card.put("account", person.account());
        card.put("agent", names.agent(env.actor()));
        card.put("tool", tool);
        card.put("correlationId", env.correlationId());
        return card;
    }

    /**
     * The names of the held call's inputs, sorted, never their values; an empty list for a call with none, and null for
     * a "continue?" with no call or a copy that can't be read.
     */
    private List<String> inputNames(HoldCheck check, IntentHoldEntity row) {
        if (check.hold().envelope().call() == null) {
            return null;
        }
        Optional<String> args = store.argsJsonFrom(check, row);
        if (args.isEmpty()) {
            return null;
        }
        try {
            JsonNode node = JSON.readTree(args.get());
            if (node == null || !node.isObject()) {
                return List.of();
            }
            TreeSet<String> out = new TreeSet<>();
            for (Iterator<String> it = node.fieldNames(); it.hasNext(); ) {
                out.add(it.next());
            }
            return List.copyOf(out);
        } catch (Exception e) {
            return null;
        }
    }

    /** What the card asks the person, in an admin's words (the person's own card speaks to them). */
    static String cardLabel(HoldCard card) {
        return card.adminLabel();
    }

    /** Why the card needed the person, in short words for an admin (the person's card says them in full). */
    static List<String> signals(HoldEnvelope.Flags f, boolean question) {
        List<String> out = new ArrayList<>();
        if (f == null) {
            return out;
        }
        if (f.outsideContent()) {
            out.add("Asked for after reading outside content");
        }
        if (f.fallback()) {
            out.add("The request couldn't be read with confidence");
        }
        if (f.budgetReached() && !question) {
            out.add("The request used its allowance of steps");
        }
        if (f.labelBroken()) {
            out.add("The tool's review doesn't match the tool");
        }
        return out;
    }

    // ── Recent ───────────────────────────────────────────────────────────────────────────────────────────

    private List<Map<String, Object>> recent(String tenant, Names names, Instant now) {
        List<Map<String, Object>> out = new ArrayList<>();
        for (IntentHoldEntity row : holds.findTop50ByWsTenantNameAndStatusChangedAtAfterOrderByStatusChangedAtDesc(
                tenant, utc(now.minus(RECENT_WINDOW)))) {
            HoldCheck check;
            try {
                check = store.check(row);
            } catch (RuntimeException e) {
                check = HoldCheck.of(HoldCheck.Result.EDITED);
            }
            if (check.result() == HoldCheck.Result.NONE) {
                continue;
            }
            Map<String, Object> item;
            if (!check.isValid()) {
                item = changedCard(row, now);
                item.remove("leftSeconds");
            } else {
                StoredHold h = check.hold();
                if (h.pendingAt(now)) {
                    continue;
                }
                item = described(h, h.envelope(), names);
                item.put("status", statusWord(h, now));
                item.put("message", statusMessage(h, now));
                // Who or what withdrew it (build order step 72): an administrator, the person's newer message, or
                // their newer request that replaced it; none for any other card.
                String by = ApprovalService.withdrawnBy(h);
                if (by != null) {
                    item.put("withdrawnBy", by);
                }
                item.put("heldAt", Instant.ofEpochSecond(h.envelope().iat()).toString());
                item.put("intact", true);
            }
            if (row.getStatusChangedAt() != null) {
                item.put("changedAt", row.getStatusChangedAt().toInstant(ZoneOffset.UTC).toString());
            }
            out.add(item);
        }
        return out;
    }

    /** Where a card ended, in one word for an admin. A card withdrawn because its request was stopped is "withdrawn". */
    static String statusWord(StoredHold h, Instant now) {
        return h.status() == HoldStatus.CANCELLED ? "withdrawn" : ApprovalService.statusWord(h, now);
    }

    /** What happened to a card, in plain words for an admin. Never its values or its result. */
    static String statusMessage(StoredHold h, Instant now) {
        boolean question = h.kind() == HoldKind.BUDGET;
        boolean noCall = h.envelope() != null && h.envelope().call() == null;
        if (h.kind() == HoldKind.ADD) {
            return addStatusMessage(h, now);
        }
        if (h.kind() == HoldKind.PLAN && h.status() != HoldStatus.CANCELLED) {
            return PlanCard.adminMessage(h, now); // build order step 114: never what the person filled in
        }
        return switch (h.status()) {
            case PENDING -> h.pendingAt(now) ? "Waiting for the person." : "Nobody answered in time.";
            case APPROVED -> "Approved.";
            case EXECUTING -> "Approved and running now.";
            case DONE -> question && noCall ? "The person continued the request." : "Approved; it ran once.";
            case FAILED -> question ? "The person continued, but the step that was waiting didn't go through."
                    : "Approved, but it didn't go through.";
            case OUTCOME_UNKNOWN -> "Approved; whether it ran is unknown. It won't run again.";
            case REJECTED -> h.pickedOther() >= 0 ? "The person meant a different one than this used, so it didn't run."
                    : "The person declined it.";
            case EXPIRED -> "Nobody answered in time.";
            case CANCELLED -> h.withdrawnForIntentOff()
                    ? "Withdrawn: its request took a step while task checks were off."
                    : StopCause.adminCard(StopCause.ofCard(h.statusReason()));
        };
    }

    /** Where a value to add stands (build order step 69), for an admin: never the value. */
    static String addStatusMessage(StoredHold h, Instant now) {
        return switch (h.status()) {
            case PENDING -> h.pendingAt(now) ? "Waiting for the person." : "Nobody answered in time.";
            case APPROVED -> "The person added it to the request.";
            case EXECUTING -> "The person added it; the step waiting on it is running now.";
            case DONE -> "The person added it; the step waiting on it ran once.";
            case FAILED -> "The person added it, but the step waiting on it didn't go through.";
            case OUTCOME_UNKNOWN -> "The person added it; whether the step waiting on it ran is unknown. It won't run "
                    + "again.";
            case REJECTED -> "The person chose not to add it.";
            case EXPIRED -> "Nobody answered in time.";
            case CANCELLED -> h.withdrawnForIntentOff()
                    ? "Withdrawn: its request took a step while task checks were off."
                    : StopCause.adminCard(StopCause.ofCard(h.statusReason()));
        };
    }

    // ── Ended per day and per tool ───────────────────────────────────────────────────────────────────────

    private Map<String, Object> ended(String tenant, ZoneId zone, Instant since, Instant now) {
        LinkedHashMap<LocalDate, long[]> perDay = new LinkedHashMap<>();
        LocalDate first = since.atZone(zone).toLocalDate();
        LocalDate today = now.atZone(zone).toLocalDate();
        for (LocalDate d = first; !d.isAfter(today); d = d.plusDays(1)) {
            perDay.put(d, new long[3]);
        }
        long[] totals = new long[3];
        for (Object[] r : holds.endedPerSlot(tenant, utc(since))) {
            int i = column(r[1]);
            if (i < 0 || r[0] == null || r[2] == null) {
                continue;
            }
            LocalDate day = Instant.ofEpochSecond(((Number) r[0]).longValue() * SLOT_SECONDS).atZone(zone)
                    .toLocalDate();
            long n = ((Number) r[2]).longValue();
            long[] counts = perDay.get(day);
            if (counts != null) {
                counts[i] += n;
                totals[i] += n;
            }
        }
        List<Map<String, Object>> days = new ArrayList<>();
        perDay.forEach((day, c) -> days.add(counted("day", day.toString(), c)));

        Map<String, long[]> perTool = new HashMap<>();
        for (Object[] r : holds.endedPerTool(tenant, utc(since))) {
            int i = column(r[1]);
            if (i < 0 || r[0] == null || r[2] == null) {
                continue;
            }
            perTool.computeIfAbsent(String.valueOf(r[0]), k -> new long[3])[i] += ((Number) r[2]).longValue();
        }
        Function<long[], Long> sum = c -> c[0] + c[1] + c[2];
        List<Map<String, Object>> tools = perTool.entrySet().stream()
                .sorted(Comparator.<Map.Entry<String, long[]>, Long>comparing(e -> sum.apply(e.getValue()))
                        .reversed().thenComparing(Map.Entry::getKey))
                .limit(MAX_TOOLS)
                .map(e -> counted("tool", e.getKey(), e.getValue()))
                .toList();

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("zone", zone.getId());
        out.put("from", first.toString());
        out.put("days", days);
        out.put("totals", counted(null, null, totals));
        out.put("tools", tools);
        return out;
    }

    /** Where a status is counted: expired, declined or withdrawn; -1 for any other. */
    static int column(Object status) {
        String s = status == null ? "" : status.toString();
        return switch (s) {
            case "EXPIRED" -> 0;
            case "REJECTED" -> 1;
            case "CANCELLED" -> 2;
            default -> -1;
        };
    }

    private static Map<String, Object> counted(String key, String value, long[] c) {
        Map<String, Object> m = new LinkedHashMap<>();
        if (key != null) {
            m.put(key, value);
        }
        m.put("expired", c[0]);
        m.put("declined", c[1]);
        m.put("withdrawn", c[2]);
        m.put("total", c[0] + c[1] + c[2]);
        return m;
    }

    private static LocalDateTime utc(Instant at) {
        return LocalDateTime.ofInstant(at, ZoneOffset.UTC);
    }

    /** A person as an admin reads them: their name, and the account they sign in with (null when not known). */
    record Person(String name, String account) {
        static final Person UNKNOWN = new Person(UNKNOWN_PERSON, null);
    }

    /** People's and agents' names, each looked up once per list. */
    private final class Names {
        private final String tenant;
        private final Map<String, Person> peopleBySub = new HashMap<>();
        private final Map<String, String> agentsById = new HashMap<>();

        Names(String tenant) {
            this.tenant = tenant;
        }

        Person person(String sub) {
            if (sub == null || sub.isBlank()) {
                return Person.UNKNOWN;
            }
            return peopleBySub.computeIfAbsent(sub, s -> {
                try {
                    return people.findByIdpSubjectAndWsTenantName(s, tenant)
                            .map(ApprovalQueueService::personOf).orElse(Person.UNKNOWN);
                } catch (RuntimeException e) {
                    return Person.UNKNOWN;
                }
            });
        }

        String agent(HoldEnvelope.Actor actor) {
            if (actor == null) {
                return UNKNOWN_AGENT;
            }
            String fallback = actor.key() != null && !actor.key().isBlank() ? actor.key() : UNKNOWN_AGENT;
            if (actor.agentId() == null) {
                return fallback;
            }
            return agentsById.computeIfAbsent(actor.agentId(), id -> {
                try {
                    return agents.findById(UUID.fromString(id)).map(GatewayAgentEntity::getAgentName)
                            .filter(n -> !n.isBlank()).orElse(fallback);
                } catch (RuntimeException e) {
                    return fallback;
                }
            });
        }
    }

    /** A person's full name (else their account), and their account: the username, else the email. */
    static Person personOf(GatewayHumanUserEntity p) {
        String account = present(p.getPreferredUsername()) ? p.getPreferredUsername()
                : present(p.getEmail()) ? p.getEmail() : null;
        String name = present(p.getFullName()) ? p.getFullName().trim()
                : present(p.getGivenName()) || present(p.getFamilyName())
                ? ((present(p.getGivenName()) ? p.getGivenName().trim() : "") + " "
                + (present(p.getFamilyName()) ? p.getFamilyName().trim() : "")).trim()
                : account;
        return name == null ? Person.UNKNOWN : new Person(name, account);
    }

    private static boolean present(String s) {
        return s != null && !s.isBlank();
    }
}
