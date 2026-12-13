package com.ws.wsAgenticSecurityGateway.agentRegistry.service;

import com.ws.wsAgenticSecurityGateway.agentRegistry.entity.GatewayHumanUserEntity;
import com.ws.wsAgenticSecurityGateway.agentRegistry.entity.GatewayNhiEntity;
import com.ws.wsAgenticSecurityGateway.agentRegistry.repository.GatewayHumanUserRepository;
import com.ws.wsAgenticSecurityGateway.agentRegistry.repository.GatewayNhiRepository;
import com.ws.wsAgenticSecurityGateway.audit.service.SignInPeople;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * A sign-in record names its sender's own person or service identity, found in the sign-in's own tenant (M1 final
 * review). The same subject can be a different person in another tenant, so the lookup never leaves the tenant.
 */
class RegistrySignInPeopleTest {

    private final GatewayHumanUserRepository humans = mock(GatewayHumanUserRepository.class);
    private final GatewayNhiRepository nhis = mock(GatewayNhiRepository.class);
    private final RegistrySignInPeople people = new RegistrySignInPeople(humans, nhis);

    @Test
    @DisplayName("a person's sign-in is looked up in its own tenant only")
    void aPersonIsFoundInTheirOwnTenant() {
        UUID id = UUID.randomUUID();
        when(humans.findByIdpSubjectAndWsTenantName("bob-sub", "tenant.b"))
                .thenReturn(Optional.of(GatewayHumanUserEntity.builder().id(id).idpSubject("bob-sub")
                        .wsTenantName("tenant.b").build()));

        assertThat(people.find("bob-sub", "HUMAN_DELEGATED", "tenant.b"))
                .isEqualTo(new SignInPeople.Ids(id.toString(), null));
        verify(humans, never()).findByIdpSubject(any());
        verifyNoInteractions(nhis);
    }

    @Test
    @DisplayName("a service identity's sign-in is looked up among service identities, in its own tenant")
    void aServiceIdentityIsFoundInItsOwnTenant() {
        UUID id = UUID.randomUUID();
        when(nhis.findByIdpSubjectAndWsTenantName("bot-sub", "tenant.b"))
                .thenReturn(Optional.of(GatewayNhiEntity.builder().id(id).idpSubject("bot-sub")
                        .wsTenantName("tenant.b").build()));

        assertThat(people.find("bot-sub", "AUTOMATED_AGENT", "tenant.b"))
                .isEqualTo(new SignInPeople.Ids(null, id.toString()));
        verify(nhis, never()).findByIdpSubject(any());
        verifyNoInteractions(humans);
    }

    @Test
    @DisplayName("the same subject known only in another tenant names no one")
    void anotherTenantsPersonIsNotUsed() {
        when(humans.findByIdpSubjectAndWsTenantName("bob-sub", "amitdev.local")).thenReturn(Optional.empty());

        assertThat(people.find("bob-sub", "HUMAN_DELEGATED", "amitdev.local")).isEqualTo(SignInPeople.Ids.NONE);
        verify(humans, never()).findByIdpSubject(any());
    }

    @Test
    @DisplayName("no subject, no tenant or an unknown kind of sign-in names no one, without a lookup")
    void nothingToLookUp() {
        assertThat(people.find(null, "HUMAN_DELEGATED", "tenant.b")).isEqualTo(SignInPeople.Ids.NONE);
        assertThat(people.find("bob-sub", "HUMAN_DELEGATED", null)).isEqualTo(SignInPeople.Ids.NONE);
        assertThat(people.find(" ", "HUMAN_DELEGATED", "tenant.b")).isEqualTo(SignInPeople.Ids.NONE);
        assertThat(people.find("bob-sub", "SOMETHING_ELSE", "tenant.b")).isEqualTo(SignInPeople.Ids.NONE);
        assertThat(people.find("bob-sub", null, "tenant.b")).isEqualTo(SignInPeople.Ids.NONE);
        verifyNoInteractions(humans, nhis);
    }
}
