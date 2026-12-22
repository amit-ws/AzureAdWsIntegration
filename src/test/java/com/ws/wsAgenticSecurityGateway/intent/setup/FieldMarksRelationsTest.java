package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.ws.wsAgenticSecurityGateway.intent.door.DoorRegistry;
import com.ws.wsAgenticSecurityGateway.intent.kind.DoorKinds;
import com.ws.wsAgenticSecurityGateway.intent.kind.TestKinds;
import com.ws.wsAgenticSecurityGateway.intent.kind.ValueKind;
import com.ws.wsAgenticSecurityGateway.intent.kind.ValueKinds;
import com.ws.wsAgenticSecurityGateway.intent.model.LabelStatus;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredLabel;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolEffect;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolLabel;
import com.ws.wsAgenticSecurityGateway.intent.setup.SetupReviewService.Review;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Build order step 96: a drafted relation on the Relations page. A field of a tool's answer carries a kind of value the
 * config pack has in force (a booking reference, by its name; a traveller's email address, by its format), and the
 * relation names where values of that kind come from and which tools take them: the tools whose approved label names
 * an input a door reads as that kind. Every field counts as written by the customer until two admins mark it.
 */
class FieldMarksRelationsTest {

    private static final String TENANT = "tenant-r";

    private final IntentFieldMarkRepository markRows = mock(IntentFieldMarkRepository.class);
    private final IntentPendingChangeRepository changes = mock(IntentPendingChangeRepository.class);
    private final IntentCapabilitySnapshotRepository snapshots = mock(IntentCapabilitySnapshotRepository.class);
    private final IntentCapabilityDefinitionRepository definitions = mock(IntentCapabilityDefinitionRepository.class);
    private final LabelStore labels = mock(LabelStore.class);
    private final DoorRegistry doors = mock(DoorRegistry.class);
    private FieldMarks marks;

    @BeforeEach
    void setUp() {
        marks = new FieldMarks(markRows, changes, snapshots, definitions, null);
        Map<String, ValueKind> travel = TestKinds.travelDesk().byKey();
        DoorKinds door = new DoorKinds(Map.of(DoorKinds.TARGET, travel.get("booking")), travel, ZoneOffset.UTC,
                "travel");
        marks.setSources(labels, doors, new ValueKinds((tenant, d) -> "travel-desk".equals(d) ? door
                : DoorKinds.NONE));
        when(doors.doors(TENANT)).thenReturn(List.of(new DoorRegistry.Door(UUID.randomUUID(), TENANT, "travel-desk",
                "Travel desk", true, null, null, true, 1, Instant.now(), null, null, null, true)));

        UUID row = UUID.randomUUID();
        when(snapshots.ownersNotRemoved(TENANT)).thenReturn(List.<Object[]>of(new Object[]{"MCP", "travel"}));
        when(snapshots.findByWsTenantNameAndProtocolAndOwnerName(TENANT, "MCP", "travel")).thenReturn(List.of(
                IntentCapabilitySnapshotEntity.builder().id(row).wsTenantName(TENANT).protocol("MCP")
                        .ownerName("travel").kind("TOOL").upstreamKey("get_booking").status("ACTIVE").build()));
        when(definitions.findCurrentForOwner(TENANT, "MCP", "travel")).thenReturn(List.of(
                IntentCapabilityDefinitionEntity.builder().id(UUID.randomUUID()).snapshotId(row)
                        .definitionText("{\"name\":\"get_booking\",\"outputSchema\":{\"type\":\"object\","
                                + "\"properties\":{\"booking_ref\":{\"type\":\"string\"},\"traveller\":{\"type\":"
                                + "\"object\",\"properties\":{\"email\":{\"type\":\"string\",\"format\":\"email\"}}},"
                                + "\"remarks\":{\"type\":\"string\"}}}}").build()));
        when(markRows.findByWsTenantNameAndStatus(TENANT, IntentFieldMarkEntity.ACTIVE)).thenReturn(List.of());
        when(changes.findByWsTenantNameAndStatusOrderByRequestedAtDesc(eq(TENANT), anyString(), any()))
                .thenReturn(List.of());
        ToolLabel change = new ToolLabel(CapabilityType.TOOL, "change_booking", ToolEffect.WRITE, "booking", false,
                null, null, null, false, "t");
        ToolLabel draft = new ToolLabel(CapabilityType.TOOL, "cancel_booking", ToolEffect.WRITE, "booking", false,
                null, null, null, false, "t");
        when(labels.all(TENANT)).thenReturn(List.of(
                stored("change_booking", LabelStatus.APPROVED, change),
                stored("cancel_booking", LabelStatus.DRAFT, draft)));
    }

    private static StoredLabel stored(String key, LabelStatus status, ToolLabel label) {
        return new StoredLabel(UUID.randomUUID(), TENANT, "MCP", "travel", key, 1, status, null, label, null, null,
                null, null, null, null, null, null, null, null);
    }

    @Test
    @DisplayName("a booking reference comes from get_booking's booking_ref and is taken by change_booking's booking "
            + "input; a label not approved takes nothing; every field is written by the customer")
    @SuppressWarnings("unchecked")
    void draftsTheRelation() {
        Review r = marks.relations(TENANT, "sub-1", Instant.now());

        List<Map<String, Object>> relations = (List<Map<String, Object>>) r.body().get("relations");
        assertThat(relations).extracting(m -> m.get("kind")).containsExactly("booking", "traveller-email");
        Map<String, Object> booking = relations.get(0);
        assertThat(booking).containsEntry("title", "A booking reference");
        assertThat((List<Map<String, Object>>) booking.get("from")).containsExactly(Map.of("owner", "travel",
                "tool", "get_booking", "path", "booking_ref", "writer", "customer"));
        assertThat((List<Map<String, Object>>) booking.get("to")).containsExactly(Map.of("owner", "travel",
                "tool", "change_booking", "input", "booking", "role", DoorKinds.TARGET));
        assertThat((List<Map<String, Object>>) relations.get(1).get("to")).as("no door reads an input as it")
                .isEmpty();

        Map<String, Object> server = ((List<Map<String, Object>>) r.body().get("servers")).get(0);
        List<Map<String, Object>> fields = (List<Map<String, Object>>) ((List<Map<String, Object>>) server
                .get("tools")).get(0).get("fields");
        assertThat(fields).extracting(f -> f.get("path") + "=" + f.get("kind") + "/" + f.get("basis"))
                .as("in the order the shape lists them").containsExactly("booking_ref=booking/name",
                        "traveller.email=traveller-email/format", "remarks=null/null");
        assertThat(fields).allSatisfy(f -> assertThat(f).containsEntry("writer", "customer"));
        assertThat(r.body()).containsEntry("kindsInForce", TestKinds.travelDesk().byKey().size());
    }

    @Test
    @DisplayName("without the config pack's kinds, the fields are still listed, carrying no kind, and no relation is "
            + "drafted")
    @SuppressWarnings("unchecked")
    void noKinds() {
        marks.setSources(labels, doors, new ValueKinds((tenant, d) -> DoorKinds.NONE));

        Review r = marks.relations(TENANT, "sub-1", Instant.now());

        assertThat((List<Object>) r.body().get("relations")).isEmpty();
        assertThat(r.body()).containsEntry("kindsInForce", 0);
        assertThat((List<Object>) r.body().get("servers")).hasSize(1);
    }
}
