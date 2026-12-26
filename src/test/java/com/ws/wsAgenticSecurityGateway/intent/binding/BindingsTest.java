package com.ws.wsAgenticSecurityGateway.intent.binding;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.intent.kind.DoorKinds;
import com.ws.wsAgenticSecurityGateway.intent.kind.TestKinds;
import com.ws.wsAgenticSecurityGateway.intent.model.LabelRole;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolEffect;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolLabel;
import com.ws.wsAgenticSecurityGateway.intent.service.TaskKeyIds;
import com.ws.wsAgenticSecurityGateway.intent.setup.FieldMarks;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import com.ws.wsAgenticSecurityGateway.common.crypto.SecretCryptoService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.transaction.PlatformTransactionManager;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.InstanceOfAssertFactories.MAP;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Build order step 97: what a read brings back is bound to its request only from fields two admins marked as written
 * by the system, only for a read that traces to the request and that the agent couldn't steer, and only for a value
 * tied to the record the read acted on and found once. The rest is only seen, with why. The request's chain of them
 * is keyed: a row changed, moved or taken out cuts the chain there, and what's past the cut binds nothing.
 */
class BindingsTest {

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final DoorKinds DESK = TestKinds.supportDesk();
    private static final String TENANT = "tenant-x";
    private static final UUID TASK = UUID.randomUUID();
    private static final byte[] KEY = "a key of thirty-two bytes, test!".getBytes(StandardCharsets.UTF_8);

    /** What helpdesk.find_tickets declares it returns: tickets, each with its own fields. */
    private static final String SHAPE = "{\"type\":\"object\",\"properties\":{\"tickets\":{\"type\":\"array\","
            + "\"items\":{\"type\":\"object\",\"properties\":{\"ticket_id\":{\"type\":\"string\"},"
            + "\"parent_ticket\":{\"type\":\"string\"},\"related_ticket\":{\"type\":\"string\"},"
            + "\"customer_email\":{\"type\":\"string\",\"format\":\"email\"},\"amount\":{\"type\":\"number\"},"
            + "\"currency\":{\"type\":\"string\"}}}}}}";
    /** The fields two admins marked as written by the system; related_ticket is the customer's. */
    private static final Set<String> WRITTEN = Set.of("tickets[].ticket_id", "tickets[].parent_ticket",
            "tickets[].customer_email", "tickets[].amount", "tickets[].currency");

    /** A read of a ticket the person typed. */
    private static final Map<String, Set<String>> OWN = Map.of("T-1001", Set.of("T-1001"));

    private static JsonNode shape() {
        try {
            return JSON.readTree(SHAPE);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static Map<String, Object> ticket(String id, String parent, String related, String email, Object amount) {
        Map<String, Object> t = new java.util.LinkedHashMap<>();
        t.put("ticket_id", id);
        t.put("parent_ticket", parent);
        t.put("related_ticket", related);
        t.put("customer_email", email);
        t.put("amount", amount);
        t.put("currency", "EUR");
        return t;
    }

    private static Map<String, Object> answer(Map<String, Object>... tickets) {
        return Map.of("tickets", List.of(tickets));
    }

    /** Each value found, by role, key and field, with why it isn't bound, or BOUND. */
    private static Map<String, String> why(List<Bindings.Found> found) {
        Map<String, String> out = new java.util.LinkedHashMap<>();
        for (Bindings.Found f : found) {
            out.put(f.role() + " " + f.key() + " " + f.path(), f.why() == null ? "BOUND" : f.why().name());
        }
        return out;
    }

    private static final ToolLabel FIND = new ToolLabel(CapabilityType.TOOL, "find_tickets", ToolEffect.READ, "ticket",
            false, null, null, null, false, "t")
            .withInputs(Map.of("status", LabelRole.PINNED, "verbose", LabelRole.IGNORABLE, "limit",
                    LabelRole.PAGE_SIZE, "query", LabelRole.QUERY), Map.of("status", "open"));

    @Nested
    @DisplayName("which values bind")
    class Found {

        @Test
        @DisplayName("a value in a field the system writes, of a record tied to the ticket the read looked up, found "
                + "once, binds; the looked-up ticket itself is the request's own; a customer's field never binds")
        void binds() {
            List<Bindings.Found> found = Bindings.found(shape(), answer(
                    ticket("T-2000", "T-1001", "T-3000", "pat@example.com", 40)), DESK, WRITTEN, OWN, true);
            assertThat(why(found)).containsExactly(
                    Map.entry("target T-2000 tickets[].ticket_id", "BOUND"),
                    Map.entry("target T-3000 tickets[].related_ticket", "CUSTOMER_WRITTEN"),
                    Map.entry("recipient pat@example.com tickets[].customer_email", "BOUND"));
            Bindings.Found bound = found.get(0);
            assertThat(bound.bound()).isTrue();
            assertThat(bound.shown()).isEqualTo("T-2000");
            assertThat(bound.recordValues()).containsEntry("amount", "40").containsEntry("currency", "EUR")
                    .doesNotContainKey("related_ticket");
            assertThat(bound.toString()).doesNotContain("T-2000").doesNotContain("pat@example.com");
            assertThat(found.get(1).recordValues()).isEmpty();
        }

        @Test
        @DisplayName("a record naming other tickets, none of them the one looked up, binds none of them; a value in "
                + "more than one record binds to none")
        void ownerAndDuplicates() {
            List<Bindings.Found> found = Bindings.found(shape(), answer(
                    ticket("T-2001", "T-1999", null, null, null),
                    ticket("T-2002", "T-1001", null, null, null),
                    ticket("T-2002", "T-1001", null, null, null)), DESK, WRITTEN, OWN, true);
            assertThat(why(found)).containsExactly(
                    Map.entry("target T-2001 tickets[].ticket_id", "OWNER"),
                    Map.entry("target T-2002 tickets[].ticket_id", "DUPLICATE"),
                    Map.entry("target T-1999 tickets[].parent_ticket", "OWNER"));
        }

        @Test
        @DisplayName("build order step 113: what a read of several values brought back traces to the one its record "
                + "names; a record naming none of them, or two that came through different typed values, binds nothing; "
                + "values that all came through one typed value trace to it")
        void rootsOfSeveral() {
            Map<String, Set<String>> two = new java.util.LinkedHashMap<>();
            two.put("T-1001", Set.of("T-1001"));
            two.put("T-1002", Set.of("T-1002"));
            List<Bindings.Found> found = Bindings.found(shape(), answer(
                    ticket("T-2001", "T-1001", null, null, null),
                    ticket("T-2002", "T-1002", null, null, null),
                    ticket("T-2003", null, null, "pat@example.com", null)), DESK, WRITTEN, two, true);
            assertThat(why(found)).containsExactly(
                    Map.entry("target T-2001 tickets[].ticket_id", "BOUND"),
                    Map.entry("target T-2002 tickets[].ticket_id", "BOUND"),
                    Map.entry("target T-2003 tickets[].ticket_id", "OWNER"),
                    Map.entry("recipient pat@example.com tickets[].customer_email", "OWNER"));
            assertThat(found).extracting(Bindings.Found::roots)
                    .containsExactly(Set.of("T-1001"), Set.of("T-1002"), Set.of(), Set.of());
            // a record naming both can't say which typed value its other values belong to
            assertThat(why(Bindings.found(shape(), answer(ticket("T-1002", "T-1001", null, "pat@example.com", null)),
                    DESK, WRITTEN, two, true)))
                    .containsExactly(Map.entry("recipient pat@example.com tickets[].customer_email", "OWNER"));
            Map<String, Set<String>> one = new java.util.LinkedHashMap<>();
            one.put("T-1001", Set.of("T-1001"));
            one.put("T-1500", Set.of("T-1001"));
            List<Bindings.Found> through = Bindings.found(shape(),
                    answer(ticket("T-2003", null, null, null, null)), DESK, WRITTEN, one, true);
            assertThat(why(through)).containsExactly(Map.entry("target T-2003 tickets[].ticket_id", "BOUND"));
            assertThat(through.get(0).roots()).containsExactly("T-1001");
        }

        /** What an order system says it returns: an order, the one it replaces, and up to 40 more fields. */
        private JsonNode orderShape(String... more) {
            com.fasterxml.jackson.databind.node.ObjectNode shape = JSON.createObjectNode().put("type", "object");
            com.fasterxml.jackson.databind.node.ObjectNode props = shape.putObject("properties");
            for (String field : List.of("order_id", "customer_id", "payment_id", "status", "total", "currency")) {
                props.putObject(field).put("type", "string");
            }
            props.putObject("replaces").put("type", "object").putObject("properties").putObject("order_id")
                    .put("type", "string");
            for (String field : more) {
                props.putObject(field).put("type", "string");
            }
            return shape;
        }

        private Set<String> allOf(JsonNode shape) {
            Set<String> out = new java.util.LinkedHashSet<>();
            com.ws.wsAgenticSecurityGateway.intent.setup.RelationDrafter.fields(shape).fields()
                    .forEach(f -> out.add(f.path()));
            return out;
        }

        private Map<String, Object> order() {
            Map<String, Object> out = new java.util.LinkedHashMap<>();
            out.put("status", "delivered");
            out.put("order_id", "ORD-55121");
            out.put("customer_id", "C-2003");
            out.put("payment_id", "PAY-90314");
            out.put("total", "42.50");
            out.put("currency", "USD");
            return out;
        }

        private static final Map<String, Set<String>> THE_ORDER = Map.of("ORD-55121", Set.of("ORD-55121"));

        @Test
        @DisplayName("build order step 113: an order's payment and customer bind through the order, each with the whole "
                + "record; a record naming two orders keeps both, though their fields have one name")
        void recordKeepsEveryNumber() {
            DoorKinds support = TestKinds.support();
            List<Bindings.Found> found = Bindings.found(orderShape(), order(), support, allOf(orderShape()), THE_ORDER,
                    true);
            assertThat(why(found)).containsExactly(Map.entry("target C-2003 customer_id", "BOUND"),
                    Map.entry("target PAY-90314 payment_id", "BOUND"));
            assertThat(found.get(1).recordValues()).isEqualTo(Map.of("order_id", "ORD-55121", "customer_id", "C-2003",
                    "payment_id", "PAY-90314", "total", "42.50", "currency", "USD", "status", "delivered"));

            Map<String, Object> two = order();
            two.put("replaces", Map.of("order_id", "ORD-55099"));
            List<Bindings.Found> both = Bindings.found(orderShape(), two, support, allOf(orderShape()), THE_ORDER,
                    true);
            assertThat(why(both)).containsEntry("target PAY-90314 payment_id", "BOUND");
            assertThat(both).filteredOn(f -> f.key().equals("PAY-90314")).singleElement().satisfies(f ->
                    assertThat(f.recordValues()).containsEntry("order_id", "ORD-55121")
                            .containsEntry("replaces.order_id", "ORD-55099"));
        }

        @Test
        @DisplayName("build order step 113: a record too large to keep whole keeps its amounts and their currency first, "
                + "then its record numbers, every one or none, then the rest")
        void recordPastTheMostKept() {
            DoorKinds support = TestKinds.support();
            String[] notes = java.util.stream.IntStream.range(0, 30).mapToObj(i -> "note_" + i).toArray(String[]::new);
            Map<String, Object> wordy = new java.util.LinkedHashMap<>();
            for (String n : notes) {
                wordy.put(n, "x".repeat(80));
            }
            wordy.putAll(order());
            JsonNode shape = orderShape(notes);
            Map<String, String> kept = Bindings.found(shape, wordy, support, allOf(shape), THE_ORDER, true).stream()
                    .filter(f -> f.key().equals("PAY-90314")).findFirst().orElseThrow().recordValues();
            assertThat(kept).containsAllEntriesOf(Map.of("order_id", "ORD-55121", "customer_id", "C-2003",
                    "payment_id", "PAY-90314", "total", "42.50", "currency", "USD"));
            assertThat(kept).hasSizeLessThanOrEqualTo(Bindings.RECORD_FIELDS_MOST).hasSizeGreaterThan(6);
            assertThat(kept.entrySet().stream().mapToInt(e -> e.getKey().length() + e.getValue().length() + 6).sum())
                    .isLessThanOrEqualTo(Bindings.RECORD_TEXT_MOST);

            String[] orders = java.util.stream.IntStream.range(0, 30).mapToObj(i -> "past" + i + "_order_id")
                    .toArray(String[]::new);
            Map<String, Object> many = order();
            for (int i = 0; i < orders.length; i++) {
                many.put(orders[i], "ORD-" + (40000 + i));
            }
            JsonNode wide = orderShape(orders);
            Map<String, String> some = Bindings.found(wide, many, support, allOf(wide), THE_ORDER, true).stream()
                    .filter(f -> f.key().equals("PAY-90314")).findFirst().orElseThrow().recordValues();
            assertThat(some).as("some of its numbers would look like all of them").containsOnlyKeys("total",
                    "currency", "status");
        }

        @Test
        @DisplayName("a read the agent could steer, or one that acted on no value of the request, binds nothing")
        void steeredOrUntraced() {
            Map<String, Object> one = answer(ticket("T-2000", "T-1001", null, null, null));
            assertThat(why(Bindings.found(shape(), one, DESK, WRITTEN, OWN, false)))
                    .containsEntry("target T-2000 tickets[].ticket_id", "NOT_FIXED");
            assertThat(why(Bindings.found(shape(), one, DESK, WRITTEN, Map.of(), true)))
                    .containsEntry("target T-2000 tickets[].ticket_id", "NO_TRACE")
                    .containsEntry("target T-1001 tickets[].parent_ticket", "NO_TRACE");
        }

        @Test
        @DisplayName("with no field marked, every value is the customer's; with no kinds, an odd shape or no answer, "
                + "nothing is found")
        void nothingMarked() {
            Map<String, Object> one = answer(ticket("T-2000", "T-1001", null, null, null));
            assertThat(why(Bindings.found(shape(), one, DESK, Set.of(), OWN, true)).values())
                    .containsOnly("CUSTOMER_WRITTEN");
            assertThat(Bindings.found(shape(), one, DoorKinds.NONE, WRITTEN, OWN, true)).isEmpty();
            assertThat(Bindings.found(JSON.createObjectNode(), one, DESK, WRITTEN, OWN, true)).isEmpty();
            assertThat(Bindings.found(shape(), null, DESK, WRITTEN, OWN, true)).isEmpty();
        }

        @Test
        @DisplayName("a value that isn't of the field's kind is no value; one answer brings at most so many")
        void notOfKindAndCapped() {
            assertThat(Bindings.found(shape(), answer(ticket("ticket two thousand", "T-1001", null, null, null)),
                    DESK, WRITTEN, OWN, true)).isEmpty();
            List<Map<String, Object>> many = new ArrayList<>();
            for (int i = 0; i < 60; i++) {
                many.add(ticket("T-" + (3000 + i), "T-1001", null, null, null));
            }
            assertThat(Bindings.found(shape(), Map.of("tickets", many), DESK, WRITTEN, OWN, true))
                    .hasSize(Bindings.MOST_PER_ANSWER);
        }
    }

    @Test
    @DisplayName("build order step 98: an answer is the request's own when each record has one address the system "
            + "wrote and every one is the person's or one bound to the request; a record without one, two in one, "
            + "anyone else's, a customer-written field only or a list too long to read whole is not")
    void ownedBy() {
        java.util.function.Predicate<String> ours = k -> k.equals(DESK.key(DoorKinds.RECIPIENT, "ana@example.com"))
                || k.equals(DESK.key(DoorKinds.RECIPIENT, "bo@example.com"));
        assertThat(Bindings.ownedBy(shape(), answer(ticket("T-1", null, null, "ana@example.com", null),
                ticket("T-2", null, null, "Bo@Example.com", null)), DESK, WRITTEN, ours)).isTrue();
        assertThat(Bindings.ownedBy(shape(), answer(ticket("T-1", null, null, "ana@example.com", null),
                ticket("T-2", null, null, "cy@example.com", null)), DESK, WRITTEN, ours)).as("someone else's")
                .isFalse();
        assertThat(Bindings.ownedBy(shape(), answer(ticket("T-1", null, null, "ana@example.com", null),
                ticket("T-2", null, null, null, null)), DESK, WRITTEN, ours)).as("a record with none").isFalse();
        assertThat(Bindings.ownedBy(shape(), answer(), DESK, WRITTEN, ours)).as("no record").isFalse();
        Set<String> customerOnly = Set.of("tickets[].ticket_id", "tickets[].parent_ticket");
        assertThat(Bindings.ownedBy(shape(), answer(ticket("T-1", null, null, "ana@example.com", null)), DESK,
                customerOnly, ours)).as("the address field isn't one the system writes").isFalse();
        List<Map<String, Object>> many = new ArrayList<>();
        for (int i = 0; i < Bindings.MOST_RECORDS + 1; i++) {
            many.add(ticket("T-" + i, null, null, "ana@example.com", null));
        }
        assertThat(Bindings.ownedBy(shape(), Map.of("tickets", many), DESK, WRITTEN, ours)).as("too long").isFalse();
        assertThat(Bindings.ownedBy(shape(), answer(ticket("T-1", null, null, "ana@example.com", null)), null,
                WRITTEN, ours)).isFalse();
        assertThat(Bindings.records(answer(ticket("T-1", null, null, null, null)), "tickets[].customer_email"))
                .isEqualTo(1);
        assertThat(Bindings.records(Map.of("owner", "ana@example.com"), "owner")).isEqualTo(1);
        assertThat(Bindings.records(Map.of("tickets", "none"), "tickets[].customer_email")).isEqualTo(-1);
    }

    @Test
    @DisplayName("a read is fixed when each other input is pinned to the label's value or changes nothing it returns; "
            + "a search, a page size, a pin set otherwise or an input the label doesn't know lets the agent steer it")
    void fixed() {
        assertThat(Bindings.fixed(FIND, Map.of("ticket", "T-1001"))).isTrue();
        assertThat(Bindings.fixed(FIND, Map.of("ticket", "T-1001", "status", "open", "verbose", true))).isTrue();
        Map<String, Object> leftOut = new java.util.HashMap<>(Map.of("ticket", "T-1001"));
        leftOut.put("query", null);
        assertThat(Bindings.fixed(FIND, leftOut)).isTrue();
        assertThat(Bindings.fixed(FIND, Map.of("ticket", "T-1001", "status", "closed"))).isFalse();
        assertThat(Bindings.fixed(FIND, Map.of("ticket", "T-1001", "status", List.of("open")))).isFalse();
        assertThat(Bindings.fixed(FIND, Map.of("ticket", "T-1001", "limit", 500))).isFalse();
        assertThat(Bindings.fixed(FIND, Map.of("ticket", "T-1001", "query", "refund"))).isFalse();
        assertThat(Bindings.fixed(FIND, Map.of("ticket", "T-1001", "sort", "newest"))).isFalse();
        assertThat(Bindings.fixed(null, Map.of())).isFalse();
    }

    // ── The request's chain, kept in a store ─────────────────────────────────────────────────────────────

    @Nested
    @DisplayName("the request's chain")
    class Chain {

        private final List<IntentBindingEntity> saved = new ArrayList<>();
        private Bindings bindings;
        private SecretCryptoService crypto;

        @BeforeEach
        @SuppressWarnings("unchecked")
        void setUp() {
            IntentBindingRepository repo = mock(IntentBindingRepository.class);
            when(repo.save(any())).thenAnswer(inv -> {
                saved.add(inv.getArgument(0));
                return inv.getArgument(0);
            });
            when(repo.findByWsTenantNameAndTaskIdOrderBySeqAsc(TENANT, TASK)).thenAnswer(inv -> List.copyOf(saved));
            crypto = mock(SecretCryptoService.class);
            when(crypto.purposeKey("key-1", BindingChain.PURPOSE)).thenReturn(KEY);
            when(crypto.encryptWith(eq("key-1"), eq(TENANT), anyString()))
                    .thenAnswer(inv -> "sealed:" + inv.getArgument(2));
            when(crypto.decryptIfEncrypted(eq(TENANT), anyString()))
                    .thenAnswer(inv -> ((String) inv.getArgument(1)).substring("sealed:".length()));
            TaskKeyIds keys = mock(TaskKeyIds.class);
            when(keys.keyIdOf(TASK)).thenReturn("key-1");
            JdbcTemplate jdbc = mock(JdbcTemplate.class);
            when(jdbc.query(anyString(), any(RowMapper.class), eq(TASK))).thenReturn(List.of(TASK));
            bindings = new Bindings(repo, crypto, keys, jdbc, mock(PlatformTransactionManager.class));
            FieldMarks marks = mock(FieldMarks.class);
            when(marks.systemWrittenFields(TENANT, "helpdesk", "find_tickets", FieldMarks.shapeS256(SHAPE)))
                    .thenReturn(WRITTEN);
            bindings.setFieldMarks(marks);
        }

        private int read(Map<String, Object> answer) {
            return bindings.observe(TENANT, TASK, "helpdesk", "find_tickets", "corr-1", FIND,
                    Map.of("ticket", "T-1001"), SHAPE, answer, DESK, OWN);
        }

        private int readThrough(Map<String, Set<String>> via, Map<String, Object> answer) {
            return bindings.observe(TENANT, TASK, "helpdesk", "find_tickets", "corr-2", FIND,
                    Map.of("ticket", "T-1001"), SHAPE, answer, DESK, via);
        }

        @Test
        @DisplayName("build order step 113: a bound value keeps which typed values it came through; one it came "
                + "through by two reads keeps both; asked about other typed values, it traces to none")
        void keepsRoots() {
            read(answer(ticket("T-2000", "T-1001", "T-3000", "pat@example.com", 40)));
            Bindings.View view = bindings.view(TENANT, TASK);
            assertThat(view.roots(DoorKinds.TARGET, "T-2000", List.of("T-9999", "T-1001"))).containsExactly("T-1001");
            assertThat(view.roots(DoorKinds.RECIPIENT, "pat@example.com", List.of("T-1001"))).containsExactly("T-1001");
            assertThat(view.roots(DoorKinds.TARGET, "T-2000", List.of("T-9999"))).isEmpty();
            assertThat(view.roots(DoorKinds.TARGET, "T-3000", List.of("T-1001"))).as("only seen").isEmpty();
            assertThat(view.roots(DoorKinds.TARGET, "T-2000", null)).isEmpty();
            assertThat(view.rooted(DoorKinds.TARGET, List.of("T-1001")))
                    .containsExactly(new Bindings.Rooted("T-2000", Set.of("T-1001")));
            assertThat(view.rooted(DoorKinds.TARGET, List.of("T-9999"))).isEmpty();
            assertThat(view.rooted(DoorKinds.TARGET, List.of("T-1001")).toString()).doesNotContain("T-2000");

            // read again through a ticket typed earlier, by way of one that came back from it
            assertThat(readThrough(Map.of("T-1500", Set.of("T-1400")),
                    answer(ticket("T-2000", "T-1500", null, null, 40)))).isEqualTo(1);
            Bindings.View both = bindings.view(TENANT, TASK);
            assertThat(both.cut()).isZero();
            assertThat(both.roots(DoorKinds.TARGET, "T-2000", List.of("T-1400", "T-1001")))
                    .containsExactly("T-1400", "T-1001");
            assertThat(both.roots(DoorKinds.TARGET, "T-2000", List.of("T-1500"))).as("not typed").isEmpty();
            assertThat(both.rooted(DoorKinds.TARGET, List.of("T-1400", "T-1001")))
                    .containsExactly(new Bindings.Rooted("T-2000", Set.of("T-1001", "T-1400")));
            assertThat(saved).extracting(IntentBindingEntity::getRootMatches)
                    .noneMatch(m -> m != null && (m.contains("T-1001") || m.contains("T-1400")));
            assertThat(bindings.boundForPerson(TENANT, TASK)).extracting(m -> m.get("value"))
                    .containsExactly("T-2000", "pat@example.com");
        }

        @Test
        @DisplayName("build order step 113: a value brought back twice has both its records, so a second read can't "
                + "leave the first one's amount out; when one can't be opened any more, none are given")
        void everyRecord() {
            read(answer(ticket("T-2000", "T-1001", null, null, 40)));
            readThrough(Map.of("T-1500", Set.of("T-1400")), answer(ticket("T-2000", "T-1500", null, null, 45)));
            Bindings.View view = bindings.view(TENANT, TASK);
            assertThat(view.records(DoorKinds.TARGET, "T-2000")).extracting(r -> r.get("amount"))
                    .containsExactly("40", "45");
            assertThat(view.records(DoorKinds.TARGET, "T-9999")).isEmpty();
            when(crypto.decryptIfEncrypted(TENANT, saved.get(1).getRecordText())).thenReturn(null);
            assertThat(bindings.view(TENANT, TASK).records(DoorKinds.TARGET, "T-2000")).isNull();
            when(crypto.decryptIfEncrypted(TENANT, saved.get(1).getRecordText())).thenReturn("{\"amount\":");
            assertThat(bindings.view(TENANT, TASK).records(DoorKinds.TARGET, "T-2000")).as("not JSON").isNull();
        }

        @Test
        @DisplayName("a value bound before build order step 113 says nothing of what it came through, so it traces to "
                + "no typed value; what it came through changed outside the gateway cuts the chain")
        void rootsOfOlderAndChangedRows() {
            read(answer(ticket("T-2000", "T-1001", null, null, 40)));
            IntentBindingEntity row = saved.get(0);
            String roots = row.getRootMatches();
            assertThat(roots).isNotBlank();
            row.setRootMatches(null);
            row.setLink(BindingChain.link(KEY, row, null)); // as it was sealed before the step
            Bindings.View older = bindings.view(TENANT, TASK);
            assertThat(older.cut()).isZero();
            assertThat(older.bound(DoorKinds.TARGET, "T-2000")).isTrue();
            assertThat(older.roots(DoorKinds.TARGET, "T-2000", List.of("T-1001"))).isEmpty();
            assertThat(older.rooted(DoorKinds.TARGET, List.of("T-1001"))).isEmpty();
            row.setRootMatches(roots);
            assertThat(bindings.view(TENANT, TASK).cut()).isEqualTo(1);
        }

        @Test
        @DisplayName("each value joins once, in order, sealed; the view binds the bound ones with their record, says "
                + "why for the rest, and the trail never shows a value")
        void joins() {
            assertThat(read(answer(ticket("T-2000", "T-1001", "T-3000", "pat@example.com", 40)))).isEqualTo(3);
            assertThat(read(answer(ticket("T-2000", "T-1001", "T-3000", "pat@example.com", 40)))).isZero();
            assertThat(saved).extracting(IntentBindingEntity::getSeq).containsExactly(1, 2, 3);
            assertThat(saved).extracting(IntentBindingEntity::getValueText).allMatch(t -> t.startsWith("sealed:"));

            Bindings.View view = bindings.view(TENANT, TASK);
            assertThat(view.cut()).isZero();
            assertThat(view.bound(DoorKinds.TARGET, "T-2000")).isTrue();
            assertThat(view.bound(DoorKinds.RECIPIENT, "pat@example.com")).isTrue();
            assertThat(view.bound(DoorKinds.TARGET, "T-3000")).isFalse();
            assertThat(view.seen(DoorKinds.TARGET, "T-3000")).contains(Bindings.NotBound.CUSTOMER_WRITTEN);
            assertThat(view.seen(DoorKinds.TARGET, "T-2000")).isEmpty();
            assertThat(view.seen(DoorKinds.TARGET, "T-9999")).isEmpty();
            assertThat(view.records(DoorKinds.TARGET, "T-2000")).hasSize(1).first().asInstanceOf(MAP)
                    .containsEntry("amount", "40").containsEntry("parent_ticket", "T-1001");
            assertThat(view.records(DoorKinds.TARGET, "T-3000")).as("only seen").isEmpty();
            assertThat(view.toString()).doesNotContain("T-2000");

            Bindings.Trail trail = bindings.trail(TENANT, TASK);
            assertThat(trail.cut()).isZero();
            assertThat(trail.rows()).hasSize(3);
            assertThat(trail.rows().toString()).doesNotContain("T-2000").doesNotContain("T-3000")
                    .doesNotContain("pat@example.com");
            assertThat(trail.rows().get(1)).containsEntry("bound", false).containsEntry("why", "CUSTOMER_WRITTEN")
                    .containsEntry("field", "tickets[].related_ticket");
            assertThat(bindings.boundForPerson(TENANT, TASK)).extracting(m -> m.get("value"))
                    .containsExactly("T-2000", "pat@example.com");
        }

        @Test
        @DisplayName("a row changed outside the gateway cuts the chain there: it and what follows bind nothing, the "
                + "trail says how many are left out, and nothing more joins the chain")
        void changedRowCuts() {
            read(answer(ticket("T-2000", "T-1001", null, "pat@example.com", 40)));
            assertThat(saved).hasSize(2);
            saved.get(0).setRecordText("sealed:{\"amount\":\"4000\"}");
            Bindings.View view = bindings.view(TENANT, TASK);
            assertThat(view.cut()).isEqualTo(2);
            assertThat(view.bound(DoorKinds.TARGET, "T-2000")).isFalse();
            assertThat(view.bound(DoorKinds.RECIPIENT, "pat@example.com")).isFalse();
            assertThat(bindings.trail(TENANT, TASK).cut()).isEqualTo(2);
            assertThat(bindings.boundForPerson(TENANT, TASK)).isEmpty();
            assertThat(read(answer(ticket("T-2005", "T-1001", null, null, null)))).isZero();
        }

        @Test
        @DisplayName("rows taken out or swapped cut the chain too; another request's rows never count")
        void movedOrRemovedRowsCut() {
            read(answer(ticket("T-2000", "T-1001", null, "pat@example.com", 40)));
            IntentBindingEntity first = saved.remove(0);
            assertThat(bindings.view(TENANT, TASK).bound(DoorKinds.RECIPIENT, "pat@example.com")).isFalse();
            saved.add(first);
            assertThat(bindings.view(TENANT, TASK).cut()).isEqualTo(2);
            saved.clear();
            saved.add(first);
            first.setTaskId(UUID.randomUUID());
            assertThat(bindings.view(TENANT, TASK).bound(DoorKinds.TARGET, "T-2000")).isFalse();
        }

        @Test
        @DisplayName("build order step 115: a tool's answer could be tied to a request only when two admins marked one "
                + "of its fields, for the shape it declares now")
        void tiesAnswers() {
            FieldMarks marks = mock(FieldMarks.class);
            when(marks.systemWrittenFields(TENANT, "helpdesk", "find_tickets", null)).thenReturn(WRITTEN);
            when(marks.systemWrittenFields(TENANT, "helpdesk", "other", null)).thenReturn(Set.of());
            bindings.setFieldMarks(marks);
            assertThat(bindings.tiesAnswers(TENANT, "helpdesk", "find_tickets")).isTrue();
            assertThat(bindings.tiesAnswers(TENANT, "helpdesk", "other")).isFalse();
            bindings.setFieldMarks(null);
            assertThat(bindings.tiesAnswers(TENANT, "helpdesk", "find_tickets")).isFalse();
        }

        @Test
        @DisplayName("without marks, every value is only seen as the customer's")
        void noMarks() {
            bindings.setFieldMarks(null);
            read(answer(ticket("T-2000", "T-1001", null, null, null)));
            assertThat(saved).extracting(IntentBindingEntity::getStatus).containsOnly(IntentBindingEntity.SEEN);
            assertThat(bindings.view(TENANT, TASK).seen(DoorKinds.TARGET, "T-2000"))
                    .contains(Bindings.NotBound.CUSTOMER_WRITTEN);
        }
    }
}
