package com.ws.wsAgenticSecurityGateway.agentRegistry.service;

import com.ws.wsAgenticSecurityGateway.agentRegistry.repository.GatewayHumanUserRepository;
import com.ws.wsAgenticSecurityGateway.agentRegistry.repository.GatewayNhiRepository;
import com.ws.wsAgenticSecurityGateway.audit.service.SignInPeople;
import com.ws.wsAgenticSecurityGateway.security.TokenClassificationService;
import org.springframework.stereotype.Component;

/** Finds a verified sign-in's person or service identity in its own tenant, for the sign-in record (M1 final review). */
@Component
public class RegistrySignInPeople implements SignInPeople {

    private final GatewayHumanUserRepository humans;
    private final GatewayNhiRepository nhis;

    public RegistrySignInPeople(GatewayHumanUserRepository humans, GatewayNhiRepository nhis) {
        this.humans = humans;
        this.nhis = nhis;
    }

    @Override
    public Ids find(String subject, String tokenType, String tenant) {
        if (subject == null || subject.isBlank() || tenant == null || tenant.isBlank()) {
            return Ids.NONE;
        }
        // The kind the pass was read as first, then the other kind: the gateway may have settled on the other kind
        // when it checked the pass with the identity provider (Step 51). A sign-in of neither kind names no one.
        boolean serviceFirst = TokenClassificationService.TOKEN_TYPE_AUTOMATED.equals(tokenType);
        if (!serviceFirst && !TokenClassificationService.TOKEN_TYPE_HUMAN.equals(tokenType)) {
            return Ids.NONE;
        }
        Ids found = serviceFirst ? service(subject, tenant) : person(subject, tenant);
        if (found.kind() != null) {
            return found;
        }
        return serviceFirst ? person(subject, tenant) : service(subject, tenant);
    }

    private Ids person(String subject, String tenant) {
        return humans.findByIdpSubjectAndWsTenantName(subject, tenant)
                .map(person -> person.getId() == null ? Ids.NONE : new Ids(person.getId().toString(), null))
                .orElse(Ids.NONE);
    }

    private Ids service(String subject, String tenant) {
        return nhis.findByIdpSubjectAndWsTenantName(subject, tenant)
                .map(service -> service.getId() == null ? Ids.NONE : new Ids(null, service.getId().toString()))
                .orElse(Ids.NONE);
    }
}
