package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.sts.service.HandOffListener;
import com.ws.wsAgenticSecurityGateway.sts.service.StsService;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.function.Predicate;

/**
 * Build order step 73: which of a person's requests the gateway handed to each agent, so an agent can't pick between
 * the person's live requests ("task shopping"). An agent gets a request on a token the gateway binds to it, and may
 * present that token for as long as it lasts; holding tokens for two of the same person's requests it could choose
 * which one a step is checked against, the wider one say. The person's latest action decides instead: once the
 * gateway hands an agent another of the person's requests, a step that agent takes on a token for an earlier one is
 * refused while the later request is live (see {@link IntentFactsService}). When the person moves on, the agents working
 * for them move on with them. The run of an exact action the person approved is the one exception.
 *
 * <p>Kept in this gateway's memory for a token's life, the only time an older token can be presented. A restart, or
 * another copy of the gateway, doesn't know the hand-offs made before it or elsewhere, so a token handed then can be
 * used as before until it runs out (two minutes).
 */
@Component
@Slf4j
public class AgentRequests implements HandOffListener {

    /** How long a hand-off is kept: a token's life, and a little for clocks. */
    static final Duration KEPT = Duration.ofSeconds(StsService.TOKEN_SECONDS + 5);
    /** At most this many (person, agent) pairs are kept; past it, those whose hand-offs ran out go, then the least used. */
    static final int MOST_PAIRS = 10_000;
    /** At most this many hand-offs are kept for one pair; past it the oldest goes. */
    static final int MOST_PER_PAIR = 16;

    /** One hand-off: the request, the token's id and when the gateway issued it. */
    record HandOff(UUID taskId, String jti, Instant at) {
    }

    private record Pair(String tenant, String sub, String idp, String agent) {
    }

    private final Clock clock;
    /** In the order pairs were last used (handed something or asked about), the longest ago first. */
    private final LinkedHashMap<Pair, Deque<HandOff>> pairs = new LinkedHashMap<>(64, 0.75f, true);
    private boolean warnedFull;

    public AgentRequests() {
        this(Clock.systemUTC());
    }

    AgentRequests(Clock clock) {
        this.clock = clock;
    }

    @Override
    public void handedOff(String tenant, String ownerSub, String ownerIdp, String agent, UUID taskId, String jti,
                          Instant at) {
        if (tenant == null || ownerSub == null || agent == null || taskId == null || at == null) {
            return;
        }
        Pair pair = new Pair(tenant, ownerSub, ownerIdp == null ? "" : ownerIdp, agent);
        Instant now = clock.instant();
        synchronized (pairs) {
            Deque<HandOff> handOffs = pairs.computeIfAbsent(pair, k -> new ArrayDeque<>());
            prune(handOffs, now);
            handOffs.addLast(new HandOff(taskId, jti, at));
            while (handOffs.size() > MOST_PER_PAIR) {
                handOffs.removeFirst();
            }
            if (pairs.size() > MOST_PAIRS) {
                makeRoom(now);
            }
        }
    }

    /**
     * The request that keeps an agent from taking a step on the token it presents now, if there is one: the newest of
     * the person's other requests handed to the agent after that token and still live (as {@code live} says), unless
     * the agent was handed this token's request again since. The token is found by its id; one this gateway didn't
     * hand (it started since, say) is placed by when it was issued, kept to the second, so only hand-offs a full second
     * later count. Empty when nothing stops the step.
     */
    public Optional<UUID> movedOnTo(String tenant, String ownerSub, String ownerIdp, String agent, UUID taskId,
                                    String jti, Instant issuedAt, Predicate<UUID> live) {
        if (tenant == null || ownerSub == null || agent == null || taskId == null || live == null) {
            return Optional.empty();
        }
        Pair pair = new Pair(tenant, ownerSub, ownerIdp == null ? "" : ownerIdp, agent);
        List<HandOff> kept;
        synchronized (pairs) {
            Deque<HandOff> handOffs = pairs.get(pair);
            if (handOffs == null) {
                return Optional.empty();
            }
            prune(handOffs, clock.instant());
            kept = new ArrayList<>(handOffs);
        }
        List<HandOff> later = later(kept, jti, issuedAt);
        Set<UUID> asked = new HashSet<>();
        for (int i = later.size() - 1; i >= 0; i--) {
            UUID t = later.get(i).taskId();
            if (taskId.equals(t)) {
                return Optional.empty(); // handed this request again since: it is the newest of those still to look at
            }
            if (asked.add(t) && live.test(t)) {
                return Optional.of(t);
            }
        }
        return Optional.empty();
    }

    /** How many pairs are kept now (for tests). */
    int size() {
        synchronized (pairs) {
            return pairs.size();
        }
    }

    /** The hand-offs made after the presented token's, oldest first. */
    private static List<HandOff> later(List<HandOff> kept, String jti, Instant issuedAt) {
        if (jti != null) {
            for (int i = kept.size() - 1; i >= 0; i--) {
                if (jti.equals(kept.get(i).jti())) {
                    return kept.subList(i + 1, kept.size());
                }
            }
        }
        if (issuedAt == null) {
            return List.of();
        }
        Instant after = issuedAt.plusSeconds(1);
        List<HandOff> out = new ArrayList<>();
        for (HandOff h : kept) {
            if (!h.at().isBefore(after)) {
                out.add(h);
            }
        }
        return out;
    }

    private static void prune(Deque<HandOff> handOffs, Instant now) {
        Instant oldest = now.minus(KEPT);
        while (!handOffs.isEmpty() && handOffs.peekFirst().at().isBefore(oldest)) {
            handOffs.removeFirst();
        }
    }

    /** Past the cap: pairs whose hand-offs have all run out go first, then those used longest ago. */
    private void makeRoom(Instant now) {
        Iterator<Map.Entry<Pair, Deque<HandOff>>> it = pairs.entrySet().iterator();
        while (it.hasNext()) {
            Deque<HandOff> handOffs = it.next().getValue();
            prune(handOffs, now);
            if (handOffs.isEmpty()) {
                it.remove();
            }
        }
        if (pairs.size() <= MOST_PAIRS) {
            return;
        }
        if (!warnedFull) {
            warnedFull = true;
            log.warn("Hand-offs: more than {} person and agent pairs were handed requests within two minutes; the "
                    + "oldest are forgotten, so their earlier tokens can be used until they run out", MOST_PAIRS);
        }
        it = pairs.entrySet().iterator();
        while (pairs.size() > MOST_PAIRS && it.hasNext()) {
            it.next();
            it.remove();
        }
    }
}
