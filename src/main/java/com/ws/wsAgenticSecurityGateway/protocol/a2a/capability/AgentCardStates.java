package com.ws.wsAgenticSecurityGateway.protocol.a2a.capability;

import org.springframework.stereotype.Component;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Where each agent's card stands in this gateway (engine plan section 19, Step 40): read, still being read again after a
 * failed read, or rejected for a bad signature. Kept in memory: after a restart every card is read again. Keyed by the
 * agent's name, as the directory and the capability registry are.
 */
@Component
public class AgentCardStates {

    public enum State {
        /** The last read worked: the skills it lists are the agent's. */
        READ,
        /** The last read failed, so the gateway keeps trying. Skills from an earlier read, if any, stay. */
        WAITING,
        /** The card failed its signature check: its skills are blocked until a read finds it good. */
        REJECTED
    }

    /**
     * One agent's card.
     *
     * @param tenant       the agent's tenant
     * @param agentName    the agent's name in the gateway
     * @param state        where the card stands
     * @param signature    what the last signature check found, null before any card was read
     * @param skills       the skills taken from the last good read
     * @param lastReadAt   when a read last worked, null if none has since this gateway started
     * @param lastTriedAt  when the gateway last tried
     * @param problem      why the last try failed or the card was rejected, in plain words, null after a good read
     * @param failures     tries that failed in a row
     * @param nextTryAt    when the gateway tries again by itself, null when it isn't going to
     */
    public record CardState(String tenant, String agentName, State state, CardSignature signature, int skills,
                            Instant lastReadAt, Instant lastTriedAt, String problem, int failures, Instant nextTryAt) {
    }

    private final Map<String, CardState> byAgent = new ConcurrentHashMap<>();

    public Optional<CardState> of(String agentName) {
        return agentName == null ? Optional.empty() : Optional.ofNullable(byAgent.get(agentName));
    }

    /** A read worked: the card's skills are the agent's, and nothing more is scheduled. */
    void read(String tenant, String agentName, CardSignature signature, int skills, Instant at) {
        byAgent.put(agentName, new CardState(tenant, agentName, State.READ, signature, skills, at, at, null, 0, null));
    }

    /** A read failed: the agent keeps its earlier skills, if any, and the gateway tries again at {@code nextTryAt}. */
    CardState failed(String tenant, String agentName, String problem, Instant at, Instant nextTryAt) {
        return byAgent.compute(agentName, (k, before) -> new CardState(tenant, agentName, State.WAITING,
                before == null ? null : before.signature(), before == null ? 0 : before.skills(),
                before == null ? null : before.lastReadAt(), at, problem,
                (before == null || before.state() != State.WAITING ? 0 : before.failures()) + 1, nextTryAt));
    }

    /** The card failed its signature check: its skills are blocked. */
    void rejected(String tenant, String agentName, CardSignature signature, Instant at) {
        byAgent.put(agentName, new CardState(tenant, agentName, State.REJECTED, signature, 0,
                null, at, signature.reason(), 0, null));
    }

    /** The next try was moved (a retry was scheduled after the state was kept). */
    void nextTry(String agentName, Instant nextTryAt) {
        byAgent.computeIfPresent(agentName, (k, s) -> s.state() != State.WAITING ? s
                : new CardState(s.tenant(), s.agentName(), s.state(), s.signature(), s.skills(), s.lastReadAt(),
                        s.lastTriedAt(), s.problem(), s.failures(), nextTryAt));
    }

    void forget(String agentName) {
        if (agentName != null) {
            byAgent.remove(agentName);
        }
    }

    /**
     * The card of the agent a skill's public name belongs to ({@code <agent>.<skill>}): the longest known agent name
     * that, with a dot, begins it.
     */
    public Optional<CardState> forSkill(String publicName) {
        if (publicName == null) {
            return Optional.empty();
        }
        CardState best = null;
        for (CardState s : byAgent.values()) {
            String prefix = s.agentName() + ".";
            if (publicName.startsWith(prefix) && publicName.length() > prefix.length()
                    && (best == null || s.agentName().length() > best.agentName().length())) {
                best = s;
            }
        }
        return Optional.ofNullable(best);
    }

    List<CardState> all() {
        return List.copyOf(byAgent.values());
    }
}
