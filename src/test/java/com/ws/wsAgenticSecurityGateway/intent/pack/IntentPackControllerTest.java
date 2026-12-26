package com.ws.wsAgenticSecurityGateway.intent.pack;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.DoubleNode;
import com.fasterxml.jackson.databind.node.IntNode;
import com.fasterxml.jackson.databind.node.LongNode;
import com.fasterxml.jackson.databind.node.TextNode;
import com.ws.wsAgenticSecurityGateway.intent.door.DoorRegistry;
import com.ws.wsAgenticSecurityGateway.intent.door.DoorSetting;
import com.ws.wsAgenticSecurityGateway.intent.model.LabelStatus;
import com.ws.wsAgenticSecurityGateway.intent.setup.TenantLabelsFixture;
import com.ws.wsAgenticSecurityGateway.security.admin.AdminActor;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.mock.http.MockHttpInputMessage;
import org.springframework.mock.web.MockHttpServletRequest;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * Build order step 45: a door's config pack for a gateway admin. Only with an admin sign-in and only the admin's own
 * tenant's doors; an approval names the item version the page showed and is refused without one (428) or from an old
 * one (412); every refusal reads as plain words; the page shows each item by section, where it stands, what it says
 * and the labels it relies on, and what the door reads now.
 */
class IntentPackControllerTest {

    static final UUID CONSOLE_ID = UUID.fromString("00000000-0000-0000-0000-0000000000c1");
    static final UUID DIRECT_ID = UUID.fromString("00000000-0000-0000-0000-0000000000d1");
    static final UUID GONE_ID = UUID.fromString("00000000-0000-0000-0000-0000000000e1");
    static final String WHY = "Reviewed with the business owner.";

    final DoorRegistry doors = mock(DoorRegistry.class);
    PackStoreTest f;
    IntentPackController controller;

    final DoorRegistry.Door console = new DoorRegistry.Door(CONSOLE_ID, PackStoreTest.TENANT, "agent-console",
            "Agent console", true, "agent-console", DoorSetting.FOLLOW, true, 1L,
            Instant.parse("2026-12-20T04:00:00Z"), "sub-1", "gw-admin", "The default door", true);
    final DoorRegistry.Door direct = new DoorRegistry.Door(DIRECT_ID, PackStoreTest.TENANT, "mcp-client-stateful",
            "Direct tool calls", false, "agent-console", DoorSetting.FOLLOW, true, 1L,
            Instant.parse("2026-12-20T04:10:00Z"), "sub-1", "gw-admin", "Direct calls from the CLI", true);
    final DoorRegistry.Door gone = new DoorRegistry.Door(GONE_ID, PackStoreTest.TENANT, "old-portal",
            "Old portal", true, "agent-console", DoorSetting.FOLLOW, false, 3L,
            Instant.parse("2026-12-20T04:20:00Z"), "sub-1", "gw-admin", "No longer used", true);

    @BeforeEach
    void setUp() {
        f = new PackStoreTest();
        f.setUp();
        controller = new IntentPackController(doors, f.store);
        when(doors.byId(PackStoreTest.TENANT, CONSOLE_ID)).thenReturn(Optional.of(console));
        when(doors.byId(PackStoreTest.TENANT, DIRECT_ID)).thenReturn(Optional.of(direct));
        when(doors.byId(PackStoreTest.TENANT, GONE_ID)).thenReturn(Optional.of(gone));
    }

    static MockHttpServletRequest signedIn() {
        MockHttpServletRequest r = new MockHttpServletRequest();
        r.setAttribute(AdminActor.ATTR, new AdminActor("sub-1", "gw-admin", PackStoreTest.TENANT));
        return r;
    }

    @SuppressWarnings("unchecked")
    static Map<String, Object> body(ResponseEntity<?> r) {
        return (Map<String, Object>) r.getBody();
    }

    @SuppressWarnings("unchecked")
    static List<Map<String, Object>> sections(ResponseEntity<?> r) {
        return (List<Map<String, Object>>) body(r).get("sections");
    }

    @SuppressWarnings("unchecked")
    static Map<String, Object> item(ResponseEntity<?> r, String section, String key) {
        for (Map<String, Object> s : sections(r)) {
            if (s.get("section").equals(section)) {
                for (Map<String, Object> i : (List<Map<String, Object>>) s.get("items")) {
                    if (i.get("key").equals(key)) {
                        return i;
                    }
                }
            }
        }
        throw new AssertionError(section + " " + key);
    }

    @Test
    @DisplayName("Without an admin sign-in every route answers 401 and reads or changes nothing")
    void needsSignIn() {
        MockHttpServletRequest none = new MockHttpServletRequest();
        UUID item = UUID.randomUUID();
        assertThat(controller.view(none, CONSOLE_ID).getStatusCode().value()).isEqualTo(401);
        assertThat(controller.install(none, CONSOLE_ID, null, new IntentPackController.InstallRequest("finance", WHY))
                .getStatusCode().value()).isEqualTo(401);
        assertThat(controller.approve(none, CONSOLE_ID, item, "\"v1\"", null,
                new IntentPackController.ReasonRequest(WHY)).getStatusCode().value()).isEqualTo(401);
        assertThat(controller.approveAll(none, CONSOLE_ID, null, null).getStatusCode().value()).isEqualTo(401);
        assertThat(controller.remove(none, CONSOLE_ID, null, null).getStatusCode().value()).isEqualTo(401);
        assertThat(controller.history(none, CONSOLE_ID, item, 20).getStatusCode().value()).isEqualTo(401);
        verifyNoInteractions(doors);
        assertThat(f.rows).isEmpty();
    }

    @Test
    @DisplayName("A door of another tenant, or none, is not found")
    void unknownDoor() {
        UUID other = UUID.randomUUID();
        ResponseEntity<?> r = controller.view(signedIn(), other);
        assertThat(r.getStatusCode().value()).isEqualTo(404);
        assertThat(body(r)).containsEntry("error", "There's no such door in this tenant.");
        assertThat(controller.install(signedIn(), other, null, new IntentPackController.InstallRequest("finance",
                WHY)).getStatusCode().value()).isEqualTo(404);
        assertThat(f.rows).isEmpty();
    }

    @Test
    @DisplayName("Before a pack: the door, nothing in force, and the shipped packs to choose from")
    void beforeAPack() {
        ResponseEntity<?> r = controller.view(signedIn(), CONSOLE_ID);
        assertThat(r.getStatusCode().value()).isEqualTo(200);
        assertThat(r.getHeaders().getCacheControl()).isEqualTo("no-store");
        Map<String, Object> b = body(r);
        assertThat(b.get("pack")).isNull();
        assertThat(b.get("sections")).isEqualTo(List.of());
        assertThat(b.get("reads")).isEqualTo(List.of());
        assertThat(b).doesNotContainKey("note");
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> shipped = (List<Map<String, Object>>) b.get("shipped");
        assertThat(shipped).extracting(m -> m.get("name")).containsExactly("finance", "support-desk", "travel-desk");
        assertThat(shipped.get(0)).containsEntry("version", 15).containsEntry("items", 137)
                .containsEntry("installable", true);
        assertThat(shipped.get(0).get("checks")).as("the order is flagged, nothing refused").isEqualTo(List.of(Map.of(
                "level", "FLAG", "headline", "No amount: always asks",
                "text", "\"Place an order\" moves money and its request names no amount, so it asks the person every "
                        + "time.")));
        assertThat(shipped.get(1)).containsEntry("installable", true);
        @SuppressWarnings("unchecked")
        Map<String, Object> door = (Map<String, Object>) b.get("door");
        assertThat(door).containsEntry("app", "agent-console").containsEntry("name", "Agent console")
                .containsEntry("takesWords", true);

        assertThat(body(controller.view(signedIn(), DIRECT_ID))).containsEntry("note", IntentPackController.NOT_USED);
    }

    @Test
    @DisplayName("Installing drafts every item, shown by section with what each says and the labels it needs")
    void install() {
        ResponseEntity<?> r = controller.install(signedIn(), CONSOLE_ID, "req-1",
                new IntentPackController.InstallRequest("finance", WHY));
        assertThat(r.getStatusCode().value()).isEqualTo(201);
        Map<String, Object> b = body(r);
        @SuppressWarnings("unchecked")
        Map<String, Object> pack = (Map<String, Object>) b.get("pack");
        assertThat(pack).containsEntry("name", "finance").containsEntry("version", 15);
        assertThat((String) pack.get("about")).startsWith("The finance demo's config pack");
        assertThat(b.get("counts")).isEqualTo(Map.of("draft", 137L, "inForce", 0L, "suspended", 0L));
        assertThat(sections(r)).extracting(s -> s.get("title")).containsExactly("Kinds", "Actions", "Request forms",
                "Wording", "Limits", "Approvals", "Relations", "Suggestions", "Examples", "Aliases", "Plans");

        Map<String, Object> order = item(r, "FORM", "order");
        assertThat(order).containsEntry("title", "An order").containsEntry("state", "DRAFT")
                .containsEntry("stateText", "Waiting for approval").containsEntry("version", 1L)
                .containsEntry("canApprove", false).containsEntry("changedBy", "gw-admin")
                .containsEntry("reason", WHY).containsEntry("source", "Version 15 of the finance config pack")
                .containsEntry("waitsFor", "Orders ask the person").containsEntry("waitsForKey", "order");
        assertThat(order.get("checks")).isEqualTo(List.of(Map.of("level", "FLAG", "headline",
                "No amount: always asks", "text", "\"Place an order\" moves money and its request names no amount, "
                        + "so it asks the person every time.")));
        assertThat(item(r, "FORM", "research").get("checks")).isEqualTo(List.of());
        assertThat(item(r, "FORM", "research")).as("a form waits for the kinds of value it reads (step 61)")
                .containsEntry("waitsFor", "A company").containsEntry("waitsForKey", "company")
                .containsEntry("waitsForSection", "KIND").containsEntry("dependsOn", List.of("KIND/company"));
        assertThat(item(r, "FORM", "order")).containsEntry("dependsOn", List.of("APPROVAL/order", "KIND/company",
                "KIND/shares"));
        assertThat(item(r, "KIND", "company")).doesNotContainKey("dependsOn");
        assertThat(order.get("needs")).isEqualTo(List.of(Map.of("name", "broker_place_order",
                "state", "its label isn't approved", "decides", false)));
        assertThat(order.get("says")).isEqualTo(List.of(
                "The part of a request that changes something, through the action Place an order.",
                "It keeps the target, a company, as the request names it. A plan's card calls it \"Company\".",
                "It keeps the direction, exactly as asked. A plan's card calls it \"Buy or sell\".",
                "It keeps the quantity, a number of shares, exactly as asked. A plan's card calls it \"Shares\"."));
        assertThat(item(r, "APPROVAL", "order").get("says")).isEqualTo(List.of(
                "Place an order: the person is asked every time, and the step waits up to 10 minutes for their "
                        + "answer."));
        assertThat(item(r, "LIMIT", "open-room").get("says")).isEqualTo(List.of("At most 10 companies."));
        assertThat(item(r, "FORM", "research").get("canApprove")).isEqualTo(false);
        assertThat(item(r, "KIND", "company").get("canApprove")).isEqualTo(true);
        assertThat(String.valueOf(b)).doesNotContain("door_client_id").doesNotContain("suspended_cause")
                .doesNotContain("intent_pack").doesNotContain(PackStoreTest.TENANT);

        assertThat(controller.install(signedIn(), CONSOLE_ID, null, new IntentPackController.InstallRequest("finance",
                WHY)).getStatusCode().value()).as("again: nothing changes").isEqualTo(200);
        ResponseEntity<?> other = controller.install(signedIn(), CONSOLE_ID, null,
                new IntentPackController.InstallRequest("support-desk", WHY));
        assertThat(other.getStatusCode().value()).isEqualTo(409);
        assertThat(body(other)).containsEntry("error", "This door has the finance config pack. Remove it before "
                + "installing another one.");
    }

    @Test
    @DisplayName("A shipped pack the checks refuse is listed as one that can't be installed; installing it says what to fix")
    void brokenShippedPack() {
        PackFiles withBroken = new PackFiles(List.of(PackFile.read(PackFileTest.finance()),
                PackFiles.load("classpath*:intent/testpacks-broken/broken-over-limit/pack.json").get(0)));
        IntentPackController c = new IntentPackController(doors, new PackStore(f.items, f.history, withBroken,
                f.labels, f.audit, PackStoreTest.direct(), f.clock, true));
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> shipped = (List<Map<String, Object>>) body(c.view(signedIn(), CONSOLE_ID))
                .get("shipped");
        assertThat(shipped).extracting(m -> m.get("installable")).containsExactly(true, false);
        assertThat(shipped.get(1).get("checks")).isEqualTo(List.of(Map.of("level", "REFUSE",
                "headline", "Above the gateway's limit", "text", PackStoreTest.OVER_LIMIT)));

        ResponseEntity<?> r = c.install(signedIn(), CONSOLE_ID, "req-1",
                new IntentPackController.InstallRequest("broken-over-limit", WHY));
        assertThat(r.getStatusCode().value()).isEqualTo(409);
        assertThat(r.getHeaders().getCacheControl()).isEqualTo("no-store");
        assertThat(body(r)).containsEntry("error", PackStore.CANT_INSTALL)
                .containsEntry("details", List.of(PackStoreTest.OVER_LIMIT));
        assertThat(String.valueOf(body(r))).doesNotContain("over-limit").doesNotContain("LIMIT/");
        assertThat(f.rows).isEmpty();
    }

    @Test
    @DisplayName("Install refusals read as plain words")
    void installRefusals() {
        assertThat(body(controller.install(signedIn(), CONSOLE_ID, null, null)))
                .containsEntry("error", IntentPackController.BAD_INSTALL);
        ResponseEntity<?> shortReason = controller.install(signedIn(), CONSOLE_ID, null,
                new IntentPackController.InstallRequest("finance", "ok"));
        assertThat(shortReason.getStatusCode().value()).isEqualTo(400);
        assertThat(body(shortReason)).containsEntry("error", "Give a reason of 10 to 500 characters.");
        ResponseEntity<?> unknown = controller.install(signedIn(), CONSOLE_ID, null,
                new IntentPackController.InstallRequest("playbook", WHY));
        assertThat(unknown.getStatusCode().value()).isEqualTo(400);
        assertThat(body(unknown)).containsEntry("error", "There's no shipped config pack by that name.");
        ResponseEntity<?> removed = controller.install(signedIn(), GONE_ID, null,
                new IntentPackController.InstallRequest("finance", WHY));
        assertThat(removed.getStatusCode().value()).isEqualTo(409);
        assertThat(body(removed)).containsEntry("error", IntentPackController.REMOVED_DOOR);
        assertThat(f.rows).isEmpty();
    }

    @Test
    @DisplayName("Approving one item names the version the page showed: none is 428, an old one 412")
    void approveOne() {
        controller.install(signedIn(), CONSOLE_ID, null, new IntentPackController.InstallRequest("finance", WHY));
        UUID research = f.row(PackStoreTest.CONSOLE, "FORM", "research").getId();
        IntentPackController.ReasonRequest why = new IntentPackController.ReasonRequest(WHY);

        ResponseEntity<?> noTag = controller.approve(signedIn(), CONSOLE_ID, research, null, null, why);
        assertThat(noTag.getStatusCode().value()).isEqualTo(428);
        assertThat(body(noTag)).containsEntry("error", IntentPackController.RELOAD_FIRST);
        assertThat(controller.approve(signedIn(), CONSOLE_ID, research, "W/\"v1\"", null, why).getStatusCode()
                .value()).as("a weak tag").isEqualTo(428);

        ResponseEntity<?> old = controller.approve(signedIn(), CONSOLE_ID, research, "\"v7\"", null, why);
        assertThat(old.getStatusCode().value()).isEqualTo(412);
        assertThat(old.getHeaders().getETag()).isEqualTo("\"v1\"");
        assertThat(body(old)).containsEntry("error", IntentPackController.CHANGED_ELSEWHERE)
                .containsEntry("currentVersion", 1L);

        ResponseEntity<?> early = controller.approve(signedIn(), CONSOLE_ID, research, "\"v1\"", null, why);
        assertThat(early.getStatusCode().value()).as("its kind of value isn't in force yet").isEqualTo(409);
        assertThat(body(early)).containsEntry("error", PackStoreTest.COMPANY_WAITS);
        UUID company = f.row(PackStoreTest.CONSOLE, "KIND", "company").getId();
        assertThat(controller.approve(signedIn(), CONSOLE_ID, company, "\"v1\"", null, why).getStatusCode().value())
                .isEqualTo(200);

        ResponseEntity<?> ok = controller.approve(signedIn(), CONSOLE_ID, research, "\"v1\"", "req-2", why);
        assertThat(ok.getStatusCode().value()).isEqualTo(200);
        assertThat(item(ok, "FORM", "research")).containsEntry("state", "IN_FORCE").containsEntry("version", 2L)
                .containsEntry("approvedBy", "gw-admin").containsKey("approvedAt");
        assertThat(body(ok).get("reads")).isEqualTo(List.of("Research on companies"));

        UUID order = f.row(PackStoreTest.CONSOLE, "FORM", "order").getId();
        ResponseEntity<?> noLabel = controller.approve(signedIn(), CONSOLE_ID, order, "\"v1\"", null, why);
        assertThat(noLabel.getStatusCode().value()).isEqualTo(409);
        assertThat(body(noLabel)).containsEntry("error", "Approve the label of broker_place_order on the Intent setup "
                + "page first: its label isn't approved.");

        assertThat(controller.approve(signedIn(), DIRECT_ID, order, "\"v1\"", null, why).getStatusCode().value())
                .as("another door's item").isEqualTo(404);
        assertThat(controller.approve(signedIn(), CONSOLE_ID, research, "\"v2\"", null,
                new IntentPackController.ReasonRequest("no")).getStatusCode().value()).isEqualTo(400);
    }

    @Test
    @DisplayName("Approving several approves what the page showed; the rest are listed with why")
    void approveSeveral() {
        controller.install(signedIn(), CONSOLE_ID, null, new IntentPackController.InstallRequest("finance", WHY));
        assertThat(controller.approveAll(signedIn(), CONSOLE_ID, null,
                new IntentPackController.ApproveRequest(WHY, List.of())).getStatusCode().value()).isEqualTo(400);
        assertThat(controller.approveAll(signedIn(), CONSOLE_ID, null, new IntentPackController.ApproveRequest(WHY,
                List.of(new IntentPackController.Seen(UUID.randomUUID(), null)))).getStatusCode().value())
                .isEqualTo(400);

        f.labelsNow.set(TenantLabelsFixture.of(List.of(PackStoreTest.sendReport(LabelStatus.APPROVED)), List.of()));
        List<IntentPackController.Seen> seen = f.rows.values().stream()
                .map(r -> new IntentPackController.Seen(r.getId(), r.getVersion())).toList();
        ResponseEntity<?> r = controller.approveAll(signedIn(), CONSOLE_ID, "req-3",
                new IntentPackController.ApproveRequest(WHY, seen));
        assertThat(r.getStatusCode().value()).isEqualTo(200);
        assertThat(body(r).get("counts")).isEqualTo(Map.of("draft", 3L, "inForce", 134L, "suspended", 0L));
        @SuppressWarnings("unchecked")
        Map<String, String> skipped = (Map<String, String>) body(r).get("skipped");
        assertThat(skipped).hasSize(3).containsKeys("An order", "Place an order", "Orders ask the person");
        assertThat(body(r).get("reads")).isEqualTo(List.of("Research on companies", "A report sent"));
    }

    @Test
    @DisplayName("A suspended item shows why and since when; the item's history reads newest first")
    void suspendedAndHistory() {
        controller.install(signedIn(), CONSOLE_ID, null, new IntentPackController.InstallRequest("finance", WHY));
        f.labelsNow.set(TenantLabelsFixture.of(List.of(PackStoreTest.placeOrder(LabelStatus.APPROVED, null, "symbol"),
                PackStoreTest.sendReport(LabelStatus.APPROVED)), List.of()));
        List<IntentPackController.Seen> seen = f.rows.values().stream()
                .map(r -> new IntentPackController.Seen(r.getId(), r.getVersion())).toList();
        controller.approveAll(signedIn(), CONSOLE_ID, null, new IntentPackController.ApproveRequest(WHY, seen));
        f.labelsNow.set(TenantLabelsFixture.of(List.of(PackStoreTest.sendReport(LabelStatus.APPROVED)),
                List.of(PackStoreTest.placeOrder(LabelStatus.STALE, "CHANGED", "symbol"))));
        f.clock.move(30);
        f.store.upkeep(PackStoreTest.TENANT);

        ResponseEntity<?> r = controller.view(signedIn(), CONSOLE_ID);
        assertThat(body(r).get("counts")).isEqualTo(Map.of("draft", 0L, "inForce", 134L, "suspended", 3L));
        assertThat(item(r, "FORM", "order")).containsEntry("state", "SUSPENDED").containsEntry("stateText", "Suspended")
                .containsEntry("why", "The tool broker_place_order changed since its label was approved; its label "
                        + "waits for review.")
                .containsEntry("suspendedSince", "2026-12-20T05:00:30Z").containsEntry("canApprove", false);
        assertThat(body(r).get("reads")).isEqualTo(List.of("Research on companies", "A report sent"));

        UUID order = f.row(PackStoreTest.CONSOLE, "FORM", "order").getId();
        ResponseEntity<?> h = controller.history(signedIn(), CONSOLE_ID, order, 20);
        assertThat(h.getStatusCode().value()).isEqualTo(200);
        assertThat(body(h)).containsEntry("item", "An order");
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> entries = (List<Map<String, Object>>) body(h).get("entries");
        assertThat(entries).extracting(e -> e.get("what")).containsExactly("Stopped deciding", "Approved",
                "Installed for review");
        assertThat(entries.get(0)).containsEntry("by", "The gateway").containsEntry("byGateway", true);
        assertThat(entries.get(1)).containsEntry("by", "gw-admin").containsEntry("reason", WHY);
        assertThat(controller.history(signedIn(), DIRECT_ID, order, 20).getStatusCode().value()).isEqualTo(404);
        assertThat(controller.history(signedIn(), CONSOLE_ID, UUID.randomUUID(), 20).getStatusCode().value())
                .isEqualTo(404);
    }

    @Test
    @DisplayName("Removing the pack: every item stops, the history stays")
    void remove() {
        controller.install(signedIn(), CONSOLE_ID, null, new IntentPackController.InstallRequest("finance", WHY));
        assertThat(controller.remove(signedIn(), CONSOLE_ID, null, new IntentPackController.ReasonRequest("x"))
                .getStatusCode().value()).isEqualTo(400);
        ResponseEntity<?> r = controller.remove(signedIn(), CONSOLE_ID, "req-4",
                new IntentPackController.ReasonRequest(WHY));
        assertThat(r.getStatusCode().value()).isEqualTo(200);
        assertThat(body(r).get("pack")).isNull();
        assertThat(sections(r)).isEmpty();
        ResponseEntity<?> again = controller.remove(signedIn(), CONSOLE_ID, null,
                new IntentPackController.ReasonRequest(WHY));
        assertThat(again.getStatusCode().value()).isEqualTo(409);
        assertThat(body(again)).containsEntry("error", "This door has no config pack.");
    }

    // ── Editing a text's wording (build order step 54) ───────────────────────────────────────────────────────

    static final String EDIT_WHY = "Our analysts call it company research.";

    void approveFinance() {
        controller.install(signedIn(), CONSOLE_ID, null, new IntentPackController.InstallRequest("finance", WHY));
        f.labelsNow.set(TenantLabelsFixture.of(List.of(PackStoreTest.placeOrder(LabelStatus.APPROVED, null, "symbol"),
                PackStoreTest.sendReport(LabelStatus.APPROVED)), List.of()));
        List<IntentPackController.Seen> seen = f.rows.values().stream()
                .map(r -> new IntentPackController.Seen(r.getId(), r.getVersion())).toList();
        controller.approveAll(signedIn(), CONSOLE_ID, null, new IntentPackController.ApproveRequest(WHY, seen));
    }

    @Test
    @DisplayName("A text on the page: the wording in force, the pack's own, the values it fills in and where people "
            + "read it")
    @SuppressWarnings("unchecked")
    void wordingOnThePage() {
        approveFinance();
        ResponseEntity<?> r = controller.view(signedIn(), CONSOLE_ID);
        Map<String, Object> w = (Map<String, Object>) item(r, "WORDING", "line-others").get("wording");
        assertThat(w).containsEntry("text", "{named}, plus up to {limit} other companies you add")
                .containsEntry("textOne", "{named}, plus up to {limit} other company you add")
                .containsEntry("packText", "{named}, plus up to {limit} other companies you add")
                .containsEntry("edited", false).containsEntry("forOne", true).containsEntry("edit", null)
                .containsEntry("where", "In the request line, on every screen that shows the request");
        assertThat((List<Map<String, Object>>) w.get("fills")).extracting(m -> m.get("name"))
                .contains("{named}", "{limit}", "{door}");
        assertThat((List<Map<String, Object>>) w.get("fills")).filteredOn(m -> m.get("name").equals("{limit}"))
                .singleElement().satisfies(m -> assertThat(m).containsEntry("meaning", "the number the limit allows")
                        .containsEntry("own", true));
        assertThat(item(r, "KIND", "company")).doesNotContainKey("wording");
        assertThat(body(r)).containsEntry("editsWaiting", 0L);
    }

    @Test
    @DisplayName("Editing a text: the edit waits beside the text in force; approving it, or dropping it, as for any item")
    @SuppressWarnings("unchecked")
    void editApproveDrop() {
        approveFinance();
        IntentPackItemEntity row = f.row(PackStoreTest.CONSOLE, "WORDING", "line-read");
        UUID id = row.getId();
        String tag = "\"v" + row.getVersion() + "\"";
        IntentPackController.WordingRequest edit = new IntentPackController.WordingRequest(
                "Company research on {named}", null, EDIT_WHY);

        assertThat(controller.editWording(signedIn(), CONSOLE_ID, id, null, null, edit).getStatusCode().value())
                .isEqualTo(428);
        assertThat(body(controller.editWording(signedIn(), CONSOLE_ID, id, null, null, edit)))
                .containsEntry("error", IntentPackController.RELOAD_BEFORE_EDIT);
        assertThat(controller.editWording(signedIn(), CONSOLE_ID, id, tag, null,
                new IntentPackController.WordingRequest(null, null, EDIT_WHY)).getStatusCode().value()).isEqualTo(400);
        assertThat(controller.editWording(signedIn(), GONE_ID, id, tag, null, edit).getStatusCode().value())
                .isEqualTo(409);
        assertThat(controller.editWording(signedIn(), DIRECT_ID, id, tag, null, edit).getStatusCode().value())
                .as("another door's item").isEqualTo(404);

        ResponseEntity<?> bad = controller.editWording(signedIn(), CONSOLE_ID, id, tag, null,
                new IntentPackController.WordingRequest("Research on {ticker}", null, EDIT_WHY));
        assertThat(bad.getStatusCode().value()).isEqualTo(409);
        assertThat(body(bad)).containsEntry("error", PackStore.EDIT_REFUSED);
        assertThat((List<String>) body(bad).get("details")).singleElement().asString().contains("{ticker}");

        ResponseEntity<?> ok = controller.editWording(signedIn(), CONSOLE_ID, id, tag, "req-e", edit);
        assertThat(ok.getStatusCode().value()).isEqualTo(200);
        Map<String, Object> it = item(ok, "WORDING", "line-read");
        assertThat(it).containsEntry("state", "IN_FORCE").containsEntry("canApprove", true);
        Map<String, Object> w = (Map<String, Object>) it.get("wording");
        assertThat(w).containsEntry("text", "Research on {named}").containsEntry("edited", false);
        assertThat((Map<String, Object>) w.get("edit")).containsEntry("text", "Company research on {named}")
                .containsEntry("by", "gw-admin").containsEntry("reason", EDIT_WHY).containsKey("at");
        assertThat(body(ok)).containsEntry("editsWaiting", 1L);

        String next = "\"v" + row.getVersion() + "\"";
        ResponseEntity<?> approved = controller.approve(signedIn(), CONSOLE_ID, id, next, "req-a",
                new IntentPackController.ReasonRequest(WHY));
        assertThat(approved.getStatusCode().value()).isEqualTo(200);
        Map<String, Object> after = (Map<String, Object>) item(approved, "WORDING", "line-read").get("wording");
        assertThat(after).containsEntry("text", "Company research on {named}").containsEntry("edited", true)
                .containsEntry("packText", "Research on {named}").containsEntry("edit", null);

        controller.editWording(signedIn(), CONSOLE_ID, id, "\"v" + row.getVersion() + "\"", null,
                new IntentPackController.WordingRequest("Desk research on {named}", null, EDIT_WHY));
        ResponseEntity<?> unread = controller.dropEdit(signedIn(), CONSOLE_ID, id, null, null,
                new IntentPackController.ReasonRequest(EDIT_WHY));
        assertThat(unread.getStatusCode().value()).isEqualTo(428);
        assertThat(body(unread)).containsEntry("error", IntentPackController.RELOAD_BEFORE_DROP);
        ResponseEntity<?> dropped = controller.dropEdit(signedIn(), CONSOLE_ID, id, "\"v" + row.getVersion() + "\"",
                null, new IntentPackController.ReasonRequest(EDIT_WHY));
        assertThat(dropped.getStatusCode().value()).isEqualTo(200);
        assertThat(((Map<String, Object>) item(dropped, "WORDING", "line-read").get("wording")).get("edit")).isNull();
        ResponseEntity<?> none = controller.dropEdit(signedIn(), CONSOLE_ID, id, "\"v" + row.getVersion() + "\"",
                null, new IntentPackController.ReasonRequest(EDIT_WHY));
        assertThat(none.getStatusCode().value()).isEqualTo(409);
        assertThat(body(none)).containsEntry("error", PackStore.NO_EDIT);

        ResponseEntity<?> h = controller.history(signedIn(), CONSOLE_ID, id, 20);
        List<Map<String, Object>> entries = (List<Map<String, Object>>) body(h).get("entries");
        assertThat(entries).extracting(e -> e.get("what")).startsWith("Waiting edit dropped", "Wording edited",
                "Approved", "Wording edited");
        assertThat(entries.get(0)).containsEntry("text", "Desk research on {named}");
        assertThat(entries.get(2)).containsEntry("text", "Company research on {named}");
    }

    @Test
    @DisplayName("A preview checks an edit and shows it as people would read it, saving nothing")
    @SuppressWarnings("unchecked")
    void preview() {
        approveFinance();
        UUID id = f.row(PackStoreTest.CONSOLE, "WORDING", "line-read").getId();
        ResponseEntity<?> r = controller.preview(signedIn(), CONSOLE_ID, id,
                new IntentPackController.PreviewRequest("Our research", null));
        assertThat(r.getStatusCode().value()).isEqualTo(200);
        assertThat(r.getHeaders().getCacheControl()).isEqualTo("no-store");
        assertThat(body(r)).containsEntry("ok", true).containsEntry("problems", List.of())
                .containsEntry("warnings", List.of("It leaves out {named}, so people won't see the values the "
                        + "request named."));
        assertThat((List<Map<String, Object>>) body(r).get("samples")).singleElement()
                .isEqualTo(Map.of("label", "People read", "text", "Our research"));
        ResponseEntity<?> bad = controller.preview(signedIn(), CONSOLE_ID, id,
                new IntentPackController.PreviewRequest("", null));
        assertThat(body(bad)).containsEntry("ok", false).containsEntry("samples", List.of());
        assertThat(controller.preview(signedIn(), CONSOLE_ID, f.row(PackStoreTest.CONSOLE, "KIND", "company")
                .getId(), new IntentPackController.PreviewRequest("x", null)).getStatusCode().value()).isEqualTo(404);
        assertThat(controller.preview(new MockHttpServletRequest(), CONSOLE_ID, id,
                new IntentPackController.PreviewRequest("x", null)).getStatusCode().value()).isEqualTo(401);
        assertThat(f.row(PackStoreTest.CONSOLE, "WORDING", "line-read").hasProposal()).isFalse();
    }

    static final UUID TRAVEL_ID = UUID.fromString("00000000-0000-0000-0000-0000000000f1");

    @Test
    @DisplayName("step 61: trying two values with a kind of value: a draft kind can be tried, a sentence says whether "
            + "they match, dates and times read in the door's time zone, nothing is written, and refusals are plain")
    void match() {
        controller.install(signedIn(), CONSOLE_ID, null, new IntentPackController.InstallRequest("finance", WHY));
        Map<UUID, Long> before = new java.util.HashMap<>();
        f.rows.values().forEach(r -> before.put(r.getId(), r.getVersion()));

        ResponseEntity<?> r = controller.match(signedIn(), CONSOLE_ID, "company",
                new IntentPackController.MatchRequest("msft", " MSFT "));
        assertThat(r.getStatusCode().value()).isEqualTo(200);
        assertThat(r.getHeaders().getCacheControl()).isEqualTo("no-store");
        assertThat(body(r)).containsEntry("kind", "A company").containsEntry("match", true)
                .containsEntry("sentence", "They match: both read as MSFT.").doesNotContainKey("timeZone");
        assertThat(body(r).get("first")).isEqualTo(Map.of("value", "msft", "valid", true, "readsAs", "MSFT"));
        assertThat(sentence(CONSOLE_ID, "company", "MSFT", "AAPL"))
                .isEqualTo("They don't match: the first reads as MSFT and the second as AAPL.");
        assertThat(sentence(CONSOLE_ID, "company", "MSFT", "Microsoft Corp"))
                .isEqualTo("They don't match: the second isn't a value of \"A company\".");
        assertThat(sentence(CONSOLE_ID, "company", "a b", "c d")).isEqualTo("Neither is a value of \"A company\", so "
                + "they don't match: a value that isn't one matches nothing.");
        assertThat(sentence(CONSOLE_ID, "shares", "10", "10.00")).isEqualTo("They match: both read as 10.");
        // an email address reads as the gateway compares it, whichever way the first was written
        assertThat(sentence(CONSOLE_ID, "email-address", "Person@Example.com", "person@example.COM"))
                .isEqualTo("They match: both read as person@example.com.");
        assertThat(sentence(CONSOLE_ID, "email-address", "Person@Example.com", "other@example.com"))
                .isEqualTo("They don't match: the first reads as person@example.com and the second as "
                        + "other@example.com.");
        assertThat(f.rows.values()).allSatisfy(row -> assertThat(row.getVersion()).isEqualTo(before.get(row.getId())));
        assertThat(f.rows.values()).as("the kind is still a draft").filteredOn(row -> "KIND".equals(row.getSection()))
                .allSatisfy(row -> assertThat(row.getStatus()).isNotEqualTo("APPROVED"));

        DoorRegistry.Door travel = new DoorRegistry.Door(TRAVEL_ID, PackStoreTest.TENANT, "travel-app", "Travel desk",
                true, "agent-console", DoorSetting.FOLLOW, true, 2L, Instant.parse("2026-12-20T04:30:00Z"), "sub-1",
                "gw-admin", "Read in India time", true, "Asia/Kolkata");
        when(doors.byId(PackStoreTest.TENANT, TRAVEL_ID)).thenReturn(Optional.of(travel));
        controller.install(signedIn(), TRAVEL_ID, null, new IntentPackController.InstallRequest("travel-desk", WHY));
        ResponseEntity<?> at = controller.match(signedIn(), TRAVEL_ID, "departs-at",
                new IntentPackController.MatchRequest("2026-12-24 18:30", "2026-12-24T13:00Z"));
        assertThat(body(at)).containsEntry("match", true).containsEntry("timeZone", "Asia/Kolkata");
        assertThat(sentence(TRAVEL_ID, "flight", "AI 202", "ai-202")).isEqualTo("They match: both read as AI202.");
        assertThat(sentence(TRAVEL_ID, "fare", "EUR 12.5", "12.50 eur"))
                .isEqualTo("They match: both read as EUR 12.50.");

        for (IntentPackController.MatchRequest bad : java.util.Arrays.asList(null,
                new IntentPackController.MatchRequest(" ", "MSFT"), new IntentPackController.MatchRequest("MSFT", null),
                new IntentPackController.MatchRequest("M".repeat(201), "MSFT"),
                new IntentPackController.MatchRequest("MSFT\nAAPL", "MSFT"))) {
            ResponseEntity<?> refused = controller.match(signedIn(), CONSOLE_ID, "company", bad);
            assertThat(refused.getStatusCode().value()).isEqualTo(400);
            assertThat(body(refused)).containsEntry("error", IntentPackController.BAD_MATCH);
        }
        ResponseEntity<?> noKind = controller.match(signedIn(), CONSOLE_ID, "planet",
                new IntentPackController.MatchRequest("a", "b"));
        assertThat(noKind.getStatusCode().value()).isEqualTo(404);
        assertThat(body(noKind)).containsEntry("error", IntentPackController.NO_KIND);
        assertThat(controller.match(signedIn(), DIRECT_ID, "company", new IntentPackController.MatchRequest("a",
                "b")).getStatusCode().value()).as("a door with no pack").isEqualTo(404);
        assertThat(controller.match(signedIn(), UUID.randomUUID(), "company", new IntentPackController.MatchRequest(
                "a", "b")).getStatusCode().value()).isEqualTo(404);
        assertThat(controller.match(new MockHttpServletRequest(), CONSOLE_ID, "company",
                new IntentPackController.MatchRequest("a", "b")).getStatusCode().value()).isEqualTo(401);
    }

    private String sentence(UUID door, String kind, String first, String second) {
        return (String) body(controller.match(signedIn(), door, kind, new IntentPackController.MatchRequest(first,
                second))).get("sentence");
    }

    @Test
    @DisplayName("When the store can't be written the answer says to try again shortly")
    void unavailable() {
        when(f.items.holdTenantChanges(anyString())).thenThrow(new IllegalStateException("lock timeout"));
        ResponseEntity<?> r = controller.install(signedIn(), CONSOLE_ID, null,
                new IntentPackController.InstallRequest("finance", WHY));
        assertThat(r.getStatusCode().value()).isEqualTo(503);
        assertThat(r.getHeaders().getFirst("Retry-After")).isEqualTo("5");
        assertThat(body(r)).containsEntry("error", IntentPackController.UNAVAILABLE);
    }

    // ── Each door's limits (build order step 62) ────────────────────────────────────────────────────────────

    @Test
    @DisplayName("The page lists every limit as it applies at the door: the pack's when in force, else the gateway's "
            + "own, with the most the gateway allows")
    @SuppressWarnings("unchecked")
    void limitsListed() {
        f.install(PackStoreTest.CONSOLE, "finance");
        List<Map<String, Object>> drafts = (List<Map<String, Object>>) body(controller.view(signedIn(), CONSOLE_ID))
                .get("limits");
        assertThat(drafts).extracting(m -> m.get("key")).containsExactly("named-most", "open-room",
                "calls-per-value", "calls-per-request", "read-request-lifetime", "change-request-lifetime",
                "read-seconds", "read-tokens");
        assertThat(drafts).allSatisfy(m -> assertThat(m).containsEntry("from", "gateway"));
        assertThat(drafts.get(1)).containsEntry("value", 10).containsEntry("ceiling", 10)
                .containsEntry("unit", "companies").containsEntry("title",
                        "Companies one request may ask the person to add");
        approveFinance();
        ResponseEntity<?> r = controller.view(signedIn(), CONSOLE_ID);
        List<Map<String, Object>> limits = (List<Map<String, Object>>) body(r).get("limits");
        assertThat(limits).allSatisfy(m -> assertThat(m).containsEntry("from", "pack").containsKey("itemId")
                .containsKey("about"));
        assertThat(limits.get(4)).containsEntry("value", 15).containsEntry("unit", "minutes")
                .containsEntry("unitOne", "minute");
        assertThat(limits.get(1)).containsEntry("unit", "companies").containsEntry("unitOne", "company");
        assertThat(limits.get(2)).containsEntry("unit", "calls").containsEntry("unitOne", "call");
        // Build order step 77: the request reader's budget, in seconds and in tokens.
        assertThat(limits.get(6)).containsEntry("key", "read-seconds").containsEntry("value", 4)
                .containsEntry("unit", "seconds").containsEntry("unitOne", "second").containsEntry("ceiling", 4);
        assertThat(limits.get(7)).containsEntry("key", "read-tokens").containsEntry("value", 256)
                .containsEntry("unit", "tokens").containsEntry("unitOne", "token").containsEntry("ceiling", 256);
        Map<String, Object> l = (Map<String, Object>) item(r, "LIMIT", "open-room").get("limit");
        assertThat(l).containsEntry("value", 10).containsEntry("unit", "companies").containsEntry("ceiling", 10)
                .containsEntry("packValue", 10).containsEntry("edited", false).containsEntry("edit", null);
        assertThat(item(r, "WORDING", "line-read")).doesNotContainKey("limit");

        List<Map<String, Object>> none = (List<Map<String, Object>>) body(controller.view(signedIn(), DIRECT_ID))
                .get("limits");
        assertThat(none).allSatisfy(m -> assertThat(m).containsEntry("from", "gateway").containsEntry("itemId", null));
        assertThat(none.get(0)).containsEntry("title", "Values one request may name").containsEntry("unit", "values")
                .containsEntry("unitOne", "value");
        assertThat(none.get(2)).containsEntry("unit", "calls");
    }

    @Test
    @DisplayName("Editing a limit: within the gateway's own, waiting beside the number in force until approved")
    @SuppressWarnings("unchecked")
    void editLimit() {
        approveFinance();
        IntentPackItemEntity row = f.row(PackStoreTest.CONSOLE, "LIMIT", "open-room");
        UUID id = row.getId();
        String tag = "\"v" + row.getVersion() + "\"";
        IntentPackController.LimitRequest one = new IntentPackController.LimitRequest(IntNode.valueOf(1), EDIT_WHY);

        assertThat(controller.editLimit(new MockHttpServletRequest(), CONSOLE_ID, id, tag, null, one)
                .getStatusCode().value()).isEqualTo(401);
        ResponseEntity<?> unread = controller.editLimit(signedIn(), CONSOLE_ID, id, null, null, one);
        assertThat(unread.getStatusCode().value()).isEqualTo(428);
        assertThat(body(unread)).containsEntry("error", IntentPackController.RELOAD_BEFORE_LIMIT);
        ResponseEntity<?> noValue = controller.editLimit(signedIn(), CONSOLE_ID, id, tag, null,
                new IntentPackController.LimitRequest(null, EDIT_WHY));
        assertThat(noValue.getStatusCode().value()).isEqualTo(400);
        assertThat(body(noValue)).containsEntry("error", IntentPackController.BAD_LIMIT);
        assertThat(controller.editLimit(signedIn(), CONSOLE_ID, id, tag, null, null).getStatusCode().value())
                .isEqualTo(400);
        assertThat(controller.editLimit(signedIn(), GONE_ID, id, tag, null, one).getStatusCode().value())
                .isEqualTo(409);
        assertThat(controller.editLimit(signedIn(), DIRECT_ID, id, tag, null, one).getStatusCode().value())
                .as("another door's item").isEqualTo(404);
        assertThat(controller.editLimit(signedIn(), UUID.randomUUID(), id, tag, null, one).getStatusCode().value())
                .isEqualTo(404);

        ResponseEntity<?> high = controller.editLimit(signedIn(), CONSOLE_ID, id, tag, null,
                new IntentPackController.LimitRequest(IntNode.valueOf(11), EDIT_WHY));
        assertThat(high.getStatusCode().value()).isEqualTo(409);
        assertThat(body(high)).containsEntry("error", PackStore.LIMIT_REFUSED);
        assertThat((List<String>) body(high).get("details")).containsExactly(
                "The limit must be a whole number from 1 to 10, the most this gateway allows.");
        for (var notWhole : List.of(TextNode.valueOf("abc"), TextNode.valueOf("2"), DoubleNode.valueOf(1.5),
                DoubleNode.valueOf(1.0))) {
            ResponseEntity<?> r = controller.editLimit(signedIn(), CONSOLE_ID, id, tag, null,
                    new IntentPackController.LimitRequest(notWhole, EDIT_WHY));
            assertThat(r.getStatusCode().value()).as("%s is refused, not turned into a whole number", notWhole)
                    .isEqualTo(400);
            assertThat(body(r)).containsEntry("error", IntentPackController.BAD_LIMIT);
        }
        for (long tooBig : new long[]{5_000_000_001L, 4_294_967_297L, -4_294_967_295L}) {
            ResponseEntity<?> huge = controller.editLimit(signedIn(), CONSOLE_ID, id, tag, null,
                    new IntentPackController.LimitRequest(LongNode.valueOf(tooBig), EDIT_WHY));
            assertThat(huge.getStatusCode().value()).as("%s is not cut down to a number that fits", tooBig)
                    .isEqualTo(409);
            assertThat((List<String>) body(huge).get("details")).containsExactly(
                    "The limit must be a whole number from 1 to 10, the most this gateway allows.");
        }

        ResponseEntity<?> ok = controller.editLimit(signedIn(), CONSOLE_ID, id, tag, "req-l", one);
        assertThat(ok.getStatusCode().value()).isEqualTo(200);
        Map<String, Object> l = (Map<String, Object>) item(ok, "LIMIT", "open-room").get("limit");
        assertThat(l).containsEntry("value", 10);
        assertThat((Map<String, Object>) l.get("edit")).containsEntry("value", 1).containsEntry("by", "gw-admin")
                .containsEntry("reason", EDIT_WHY).containsKey("at");
        assertThat(((List<Map<String, Object>>) body(ok).get("limits")).get(1)).as("still the approved number")
                .containsEntry("value", 10);

        ResponseEntity<?> approved = controller.approve(signedIn(), CONSOLE_ID, id, "\"v" + row.getVersion() + "\"",
                "req-a", new IntentPackController.ReasonRequest(WHY));
        assertThat(approved.getStatusCode().value()).isEqualTo(200);
        assertThat(((List<Map<String, Object>>) body(approved).get("limits")).get(1)).containsEntry("value", 1)
                .containsEntry("from", "pack");
        assertThat((Map<String, Object>) item(approved, "LIMIT", "open-room").get("limit"))
                .containsEntry("value", 1).containsEntry("edited", true).containsEntry("packValue", 10)
                .containsEntry("unitOne", "company");
        assertThat((List<String>) item(approved, "LIMIT", "open-room").get("says")).as("a limit of 1 in the singular")
                .containsExactly("At most 1 company.");
        assertThat((List<String>) item(approved, "LIMIT", "calls-per-value").get("says"))
                .containsExactly("At most 30 calls.");

        List<Map<String, Object>> entries = (List<Map<String, Object>>) body(controller.history(signedIn(),
                CONSOLE_ID, id, 20)).get("entries");
        assertThat(entries).extracting(e -> e.get("what")).startsWith("Approved", "Limit edited");
        assertThat(entries.get(1)).containsEntry("value", 1).containsEntry("unit", "companies")
                .containsEntry("unitOne", "company").doesNotContainKey("text");

        IntentPackItemEntity text = f.row(PackStoreTest.CONSOLE, "WORDING", "line-read");
        ResponseEntity<?> notLimit = controller.editLimit(signedIn(), CONSOLE_ID, text.getId(),
                "\"v" + text.getVersion() + "\"", null, one);
        assertThat(notLimit.getStatusCode().value()).isEqualTo(409);
        assertThat(body(notLimit)).containsEntry("error", PackStore.NOT_LIMIT);
    }

    @Test
    @DisplayName("A limit is read from the request as sent: only a whole number counts, and an unreadable body says so")
    void limitAsSent() throws Exception {
        ObjectMapper json = new ObjectMapper();
        String why = ",\"reason\":\"" + EDIT_WHY + "\"}";
        assertThat(IntentPackController.wholeNumber(json.readValue("{\"value\":2" + why,
                IntentPackController.LimitRequest.class).value())).isEqualTo(2);
        for (String sent : List.of("\"abc\"", "\"2\"", "1.5", "2.0", "null", "true", "[2]", "{\"n\":2}")) {
            IntentPackController.LimitRequest r = json.readValue("{\"value\":" + sent + why,
                    IntentPackController.LimitRequest.class);
            assertThat(IntentPackController.wholeNumber(r.value())).as(sent).isNull();
        }
        assertThat(json.readValue("{\"reason\":\"x\"}", IntentPackController.LimitRequest.class).value()).isNull();
        assertThat(IntentPackController.wholeNumber(json.readValue("{\"value\":99999999999" + why,
                IntentPackController.LimitRequest.class).value())).isEqualTo(Integer.MAX_VALUE);
        assertThat(IntentPackController.wholeNumber(json.readValue("{\"value\":-99999999999" + why,
                IntentPackController.LimitRequest.class).value())).isEqualTo(Integer.MIN_VALUE);

        MockHttpServletRequest limit = new MockHttpServletRequest("PUT",
                "/api/admin/intent/doors/" + CONSOLE_ID + "/pack/items/" + UUID.randomUUID() + "/limit");
        MockHttpServletRequest wording = new MockHttpServletRequest("PUT",
                "/api/admin/intent/doors/" + CONSOLE_ID + "/pack/items/" + UUID.randomUUID() + "/wording");
        HttpMessageNotReadableException unreadable = new HttpMessageNotReadableException("bad",
                new MockHttpInputMessage(new byte[0]));
        assertThat(body(controller.unreadable(unreadable, limit))).containsEntry("error", IntentPackController.BAD_LIMIT);
        assertThat(body(controller.unreadable(unreadable, wording))).containsEntry("error", IntentPackController.BAD_BODY);
        assertThat(controller.unreadable(unreadable, limit).getStatusCode().value()).isEqualTo(400);
    }
}
