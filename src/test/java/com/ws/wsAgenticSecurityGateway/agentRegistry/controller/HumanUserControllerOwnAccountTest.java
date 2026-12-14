package com.ws.wsAgenticSecurityGateway.agentRegistry.controller;

import com.ws.wsAgenticSecurityGateway.agentRegistry.entity.GatewayHumanUserEntity;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.HumanUserService;
import com.ws.wsAgenticSecurityGateway.security.ClientAddress;
import com.ws.wsAgenticSecurityGateway.security.admin.AdminActor;
import com.ws.wsAgenticSecurityGateway.security.admin.AdminRefusal;
import com.ws.wsAgenticSecurityGateway.security.admin.AdminRefusalRecorder;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.http.ResponseEntity;
import org.springframework.mock.web.MockHttpServletRequest;

import java.util.List;
import java.util.Map;
import java.util.NoSuchElementException;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * An admin can't approve, block or unblock their own account. Found live: an admin whose sign-in an agent console
 * reused got a person record waiting for approval; once such an admin can use the admin pages, approving that record
 * would be approving themselves, and blocking it could lock a lone admin out.
 */
class HumanUserControllerOwnAccountTest {

    private static final UUID MINE = UUID.randomUUID();
    private static final UUID THEIRS = UUID.randomUUID();
    private static final String ADDRESS = "10.0.0.7";

    private HumanUserService people;
    private AdminRefusalRecorder refusals;
    private HumanUserController controller;
    private MockHttpServletRequest request;

    @BeforeEach
    void setUp() {
        people = mock(HumanUserService.class);
        refusals = mock(AdminRefusalRecorder.class);
        ClientAddress address = mock(ClientAddress.class);
        when(address.of(any())).thenReturn(ADDRESS);
        controller = new HumanUserController(people, address, refusals);
        when(people.findById(MINE)).thenReturn(Optional.of(person(MINE, "sub-admin", "admin-one")));
        when(people.findById(THEIRS)).thenReturn(Optional.of(person(THEIRS, "sub-other", "someone")));
        request = new MockHttpServletRequest();
        request.setAttribute(AdminActor.ATTR, new AdminActor("sub-admin", "admin-one", "t1"));
    }

    @Test
    @DisplayName("approving, blocking or unblocking one's own account: 403 in plain words, counted, nothing changed")
    void ownAccountRefused() {
        List<ResponseEntity<Map<String, Object>>> answers = List.of(
                controller.approveHuman(MINE, request),
                controller.blockHuman(MINE, Map.of("reason", "testing"), request),
                controller.unblockHuman(MINE, request));
        for (ResponseEntity<Map<String, Object>> answer : answers) {
            assertThat(answer.getStatusCode().value()).isEqualTo(403);
            assertThat(answer.getBody()).containsEntry("error", AdminRefusal.OWN_ACCOUNT.message());
            assertThat(answer.getHeaders().getCacheControl()).isEqualTo("no-store");
        }
        verify(people, never()).approveHumanUser(any(), any(), any());
        verify(people, never()).blockHumanUser(any(), any(), any(), any());
        verify(people, never()).unblockHumanUser(any(), any(), any());
        verify(refusals, times(3)).refused(AdminRefusal.OWN_ACCOUNT, ADDRESS, "t1");
    }

    @Test
    @DisplayName("another person's account: each change goes ahead under the admin's name, nothing refused")
    void someoneElsesAccount() {
        GatewayHumanUserEntity them = person(THEIRS, "sub-other", "someone");
        when(people.approveHumanUser(THEIRS, "admin-one", ADDRESS)).thenReturn(them);
        when(people.blockHumanUser(THEIRS, "why", "admin-one", ADDRESS))
                .thenReturn(new HumanUserService.BlockResult(them, 0, List.of()));
        when(people.unblockHumanUser(THEIRS, "admin-one", ADDRESS)).thenReturn(them);

        assertThat(controller.approveHuman(THEIRS, request).getStatusCode().value()).isEqualTo(200);
        assertThat(controller.blockHuman(THEIRS, Map.of("reason", "why"), request).getStatusCode().value())
                .isEqualTo(200);
        assertThat(controller.unblockHuman(THEIRS, request).getStatusCode().value()).isEqualTo(200);
        verify(people).approveHumanUser(THEIRS, "admin-one", ADDRESS);
        verify(people).blockHumanUser(THEIRS, "why", "admin-one", ADDRESS);
        verify(people).unblockHumanUser(THEIRS, "admin-one", ADDRESS);
        verify(refusals, never()).refused(any(), any(), any());
    }

    @Test
    @DisplayName("an account the admin's tenant doesn't have: 404 as before, not a refusal")
    void unknownAccount() {
        UUID nobody = UUID.randomUUID();
        when(people.findById(nobody)).thenReturn(Optional.empty());
        when(people.approveHumanUser(eq(nobody), any(), any())).thenThrow(new NoSuchElementException("none"));
        assertThat(controller.approveHuman(nobody, request).getStatusCode().value()).isEqualTo(404);
        verify(refusals, never()).refused(any(), any(), any());
    }

    @Test
    @DisplayName("a record with no subject is never taken for the admin's own")
    void recordWithoutSubject() {
        UUID unnamed = UUID.randomUUID();
        GatewayHumanUserEntity record = person(unnamed, null, "unnamed");
        when(people.findById(unnamed)).thenReturn(Optional.of(record));
        when(people.approveHumanUser(unnamed, "admin-one", ADDRESS)).thenReturn(record);
        assertThat(controller.approveHuman(unnamed, request).getStatusCode().value()).isEqualTo(200);
        verify(refusals, never()).refused(any(), any(), any());
    }

    private static GatewayHumanUserEntity person(UUID id, String subject, String name) {
        GatewayHumanUserEntity person = new GatewayHumanUserEntity();
        person.setId(id);
        person.setIdpSubject(subject);
        person.setPreferredUsername(name);
        person.setStatus("PENDING");
        return person;
    }
}
