package com.ws.wsAgenticSecurityGateway.protocol.a2a.capability;

import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentRegistryService;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.protocol.a2a.outbound.A2aAgentDirectory;
import org.springframework.context.ApplicationEventPublisher;

import java.io.IOException;
import java.time.Clock;
import java.time.Duration;

/**
 * Builds the agent ingestion service for tests in any package: no trusted signing keys, its own card states, and
 * retries kept on a {@link ManualScheduler} (they run only when a test runs them), waits of 5 to 300 seconds with no
 * randomness (each wait is its upper bound).
 */
public final class A2aIngestionForTests {

    private A2aIngestionForTests() {
    }

    public static A2aAgentIngestionService service(A2aAgentDirectory directory, A2aCapabilityRegistrar registrar,
                                                   AgentRegistryService agents, GatewayAuditService audit,
                                                   AgentCardFetcher fetcher, ApplicationEventPublisher events) {
        return service(directory, registrar, agents, audit, fetcher, events, noKeys(), new AgentCardStates(),
                new ManualScheduler());
    }

    public static A2aAgentIngestionService service(A2aAgentDirectory directory, A2aCapabilityRegistrar registrar,
                                                   AgentRegistryService agents, GatewayAuditService audit,
                                                   AgentCardFetcher fetcher, ApplicationEventPublisher events,
                                                   AgentCardSignatureVerifier verifier, AgentCardStates states,
                                                   ManualScheduler scheduler) {
        AgentCardRetrier retrier = new AgentCardRetrier(scheduler, Duration.ofSeconds(5), Duration.ofSeconds(300),
                () -> 1.0);
        return new A2aAgentIngestionService(directory, registrar, agents, audit, fetcher, events, verifier, states,
                retrier);
    }

    /** Puts an agent's card in the "being tried again" state, as a failed read would. */
    public static void waiting(AgentCardStates states, String tenant, String agentName, String problem,
                               java.time.Instant nextTryAt) {
        states.failed(tenant, agentName, problem, java.time.Instant.now(), nextTryAt);
    }

    /** Puts an agent's card in the "failed its signature check" state. */
    public static void rejected(AgentCardStates states, String tenant, String agentName, String reason) {
        states.rejected(tenant, agentName, new CardSignature(CardSignature.Status.BAD, reason, "k1", "ES256",
                java.util.List.of()), java.time.Instant.now());
    }

    /** Puts an agent's card in the "read" state. */
    public static void read(AgentCardStates states, String tenant, String agentName) {
        states.read(tenant, agentName, CardSignature.unsigned(), 1, java.time.Instant.now());
    }

    /** A verifier that trusts no key and may read no key set. */
    public static AgentCardSignatureVerifier noKeys() {
        return new AgentCardSignatureVerifier(new AgentCardSigningKeys(null, null, uri -> {
            throw new IOException("no key sets in tests");
        }, Clock.systemUTC()));
    }
}
