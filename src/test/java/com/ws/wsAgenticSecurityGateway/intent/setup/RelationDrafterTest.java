package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.ws.wsAgenticSecurityGateway.intent.kind.DoorKinds;
import com.ws.wsAgenticSecurityGateway.intent.kind.TestKinds;
import com.ws.wsAgenticSecurityGateway.intent.kind.ValueKind;
import com.ws.wsAgenticSecurityGateway.intent.model.LabelRole;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolEffect;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolLabel;
import com.ws.wsAgenticSecurityGateway.intent.pack.PackKinds;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Build order step 96: how the gateway drafts relations from the answer shapes tools declare. The fields of a shape it
 * can check are listed down to four levels, fifty at most; each is read for the one kind of value it carries, by its
 * declared format first, then by its name, and only for a kind whose values its type can hold. A field no kind fits,
 * or more than one fits, carries none.
 */
class RelationDrafterTest {

    private static final ObjectMapper JSON = new ObjectMapper();

    private static JsonNode shape(String json) {
        try {
            return JSON.readTree(json);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static final String BOOKING = """
            {"type": "object", "properties": {
              "booking_ref": {"type": "string"},
              "traveller": {"type": "object", "properties": {
                "email": {"type": "string", "format": "email"}, "name": {"type": "string"}}},
              "legs": {"type": "array", "items": {"type": "object", "properties": {
                "flight": {"type": "string"}, "departs": {"type": "string", "format": "date-time"},
                "seats": {"type": "integer"}}}},
              "tags": {"type": "array", "items": {"type": "string"}},
              "meta": {"$ref": "#/$defs/meta"},
              "bad.name": {"type": "string"},
              "open": {"type": "object", "additionalProperties": true},
              "paid": {"type": "boolean"},
              "note": {"type": ["string", "null"]}},
             "$defs": {"meta": {"type": "object", "properties": {"x": {"type": "string"}}}}}
            """;

    private static Collection<ValueKind> travel() {
        return TestKinds.travelDesk().byKey().values();
    }

    private static Map<String, RelationDrafter.Field> byPath(RelationDrafter.Fields fields) {
        Map<String, RelationDrafter.Field> out = new LinkedHashMap<>();
        fields.fields().forEach(f -> out.put(f.path(), f));
        return out;
    }

    @Test
    @DisplayName("the fields of a shape: plain values in objects and lists, by dotted path with [] for a list; a part "
            + "behind a reference, a name that isn't plain and an open object list nothing")
    void listsTheFields() {
        RelationDrafter.Fields fields = RelationDrafter.fields(shape(BOOKING));

        assertThat(fields.fields()).extracting(RelationDrafter.Field::path).containsExactly("booking_ref",
                "traveller.email", "traveller.name", "legs[].flight", "legs[].departs", "legs[].seats", "tags[]",
                "paid", "note");
        assertThat(fields.more()).isZero();
        Map<String, RelationDrafter.Field> f = byPath(fields);
        assertThat(f.get("traveller.email")).isEqualTo(new RelationDrafter.Field("traveller.email", "email",
                "string", "email"));
        assertThat(f.get("legs[].seats").type()).isEqualTo("integer");
        assertThat(f.get("tags[]").name()).isEqualTo("tags");
        assertThat(f.get("note").type()).as("a value that may also be null").isEqualTo("string");
    }

    @Test
    @DisplayName("an open shape lists no fields; a shape the gateway can't check lists none at all (null)")
    void openAndUncheckable() {
        assertThat(RelationDrafter.fields(shape("{\"type\":\"object\",\"additionalProperties\":true}")).fields())
                .isEmpty();
        assertThat(RelationDrafter.fields(shape("{\"type\":\"object\",\"properties\":{\"a\":{\"type\":\"string\","
                + "\"pattern\":\"^(a+)+$\"}}}"))).isNull();
        assertThat(RelationDrafter.fields(null)).isNull();
        assertThat(RelationDrafter.fields(shape("[1]"))).isNull();
    }

    @Test
    @DisplayName("fields are listed four levels deep at most, fifty at most, with how many more there were")
    void limits() {
        JsonNode deep = shape("{\"type\":\"object\",\"properties\":{\"a\":{\"type\":\"object\",\"properties\":{"
                + "\"b\":{\"type\":\"object\",\"properties\":{\"c\":{\"type\":\"object\",\"properties\":{"
                + "\"d\":{\"type\":\"string\"},\"e\":{\"type\":\"object\",\"properties\":{"
                + "\"f\":{\"type\":\"string\"}}}}}}}}}}}");
        assertThat(RelationDrafter.fields(deep).fields()).extracting(RelationDrafter.Field::path)
                .containsExactly("a.b.c.d");

        ObjectNode wide = JSON.createObjectNode().put("type", "object");
        ObjectNode props = wide.putObject("properties");
        for (int i = 0; i < 60; i++) {
            props.putObject("f" + i).put("type", "string");
        }
        RelationDrafter.Fields fields = RelationDrafter.fields(wide);
        assertThat(fields.fields()).hasSize(RelationDrafter.FIELDS_MOST);
        assertThat(fields.more()).isEqualTo(10);
    }

    @Test
    @DisplayName("each field's kind: by its declared format first, then by its name, only where its type can hold the "
            + "kind's values")
    void matchesKinds() {
        Map<String, RelationDrafter.Field> f = byPath(RelationDrafter.fields(shape(BOOKING)));
        Map<String, String> found = new LinkedHashMap<>();
        f.forEach((path, field) -> {
            RelationDrafter.Match m = RelationDrafter.match(field, travel());
            found.put(path, m == null ? null : m.kind().key() + "/" + m.basis());
        });
        Map<String, String> expected = new LinkedHashMap<>();
        expected.put("booking_ref", "booking/name");
        expected.put("traveller.email", "traveller-email/format");
        expected.put("traveller.name", null);
        expected.put("legs[].flight", "flight/name");
        expected.put("legs[].departs", "departs-at/format");
        expected.put("legs[].seats", "seats/name");
        expected.put("tags[]", null);
        expected.put("paid", null);
        expected.put("note", null);
        assertThat(found).isEqualTo(expected);

        assertThat(RelationDrafter.match(new RelationDrafter.Field("seats", "seats", "string", null), travel()))
                .as("a text field can't hold a whole number").isNull();
        assertThat(RelationDrafter.match(new RelationDrafter.Field("id", "id", "string", null), travel()))
                .as("a bare reference says nothing about what it refers to").isNull();
        assertThat(RelationDrafter.match(new RelationDrafter.Field("x", "bookingReference", "string", null),
                travel()).kind().key()).isEqualTo("booking");
        assertThat(RelationDrafter.match(new RelationDrafter.Field("x", "flight_no", "string", null), travel())
                .kind().key()).isEqualTo("flight");
        assertThat(RelationDrafter.match(new RelationDrafter.Field("x", "flight", "string", null), List.of()))
                .isNull();
    }

    @Test
    @DisplayName("two kinds fit: the name decides between kinds of the same format; when it can't, the field carries "
            + "none")
    void ambiguous() {
        List<ValueKind> both = new ArrayList<>(TestKinds.supportDesk().byKey().values());
        both.addAll(travel());
        assertThat(RelationDrafter.match(new RelationDrafter.Field("email", "email", "string", "email"), both))
                .isNull();
        RelationDrafter.Match m = RelationDrafter.match(new RelationDrafter.Field("customer_email", "customer_email",
                "string", "email"), both);
        assertThat(m.kind().key()).isEqualTo("customer-email");
        assertThat(m.basis()).isEqualTo(RelationDrafter.BY_FORMAT);
    }

    @Test
    @DisplayName("build order step 113: a field named for one of the types a kind tells its values apart by carries "
            + "that kind: an order's own number, its customer's and its payment's are all support records; its total, "
            + "its status and who asked are none")
    void typesOfAKind() {
        Collection<ValueKind> support = TestKinds.support().byKey().values();
        for (String name : List.of("order_id", "customer_id", "payment_id", "ticket_id", "subscription_id",
                "relatedOrderId", "order_number", "record_id", "support_record")) {
            RelationDrafter.Match m = RelationDrafter.match(new RelationDrafter.Field(name, name, "string", null),
                    support);
            assertThat(m).as(name).isNotNull();
            assertThat(m.kind().key()).as(name).isEqualTo("record");
            assertThat(m.basis()).as(name).isEqualTo(RelationDrafter.BY_NAME);
        }
        for (String name : List.of("total", "status", "requester_id", "id", "order_status", "orders_placed",
                "border_id")) {
            assertThat(RelationDrafter.match(new RelationDrafter.Field(name, name, "string", null), support)).as(name)
                    .isNull();
        }
    }

    @Test
    @DisplayName("a kind with no title is matched by its key alone, never by the stand-in word 'value'")
    void untitledKind() {
        ValueKind untitled = PackKinds.kind("voucher", null, JSON.createObjectNode().put("shape", "^V[0-9]{6}$"));
        assertThat(untitled.one()).as("what it is called in sentences").isEqualTo("value");
        assertThat(RelationDrafter.match(new RelationDrafter.Field("value", "value", "string", null),
                List.of(untitled))).isNull();
        assertThat(RelationDrafter.match(new RelationDrafter.Field("total_value", "total_value", "string", null),
                List.of(untitled))).isNull();
        assertThat(RelationDrafter.match(new RelationDrafter.Field("voucher_code", "voucher_code", "string", null),
                List.of(untitled)).kind()).isSameAs(untitled);
    }

    @Test
    @DisplayName("a name's words: split at underscores, dashes and where a capital starts a word, lower case")
    void words() {
        assertThat(RelationDrafter.words("customerOrderID")).containsExactly("customer", "order", "id");
        assertThat(RelationDrafter.words("HTTPServerURL")).containsExactly("http", "server", "url");
        assertThat(RelationDrafter.words("order-number")).containsExactly("order", "number");
        assertThat(RelationDrafter.words("flight_no")).containsExactly("flight", "no");
        assertThat(RelationDrafter.words(null)).isEmpty();
        assertThat(RelationDrafter.plainName("ok_name-1")).isTrue();
        assertThat(RelationDrafter.plainName("a.b")).isFalse();
        assertThat(RelationDrafter.plainName("a b")).isFalse();
        assertThat(RelationDrafter.plainName("x".repeat(65))).isFalse();
    }

    @Test
    @DisplayName("the inputs of a label that take a record: what it acts on, who it goes to, and inputs with those "
            + "roles, by the role names the door's kinds use")
    void takingInputs() {
        ToolLabel label = new ToolLabel(CapabilityType.TOOL, "change_booking", ToolEffect.WRITE, "booking", false,
                null, null, "email", false, "t")
                .withInputs(Map.of("new_flight", LabelRole.NEW_VALUE, "note", LabelRole.PAYLOAD), Map.of());
        assertThat(FieldMarks.taking(label)).containsExactlyInAnyOrderEntriesOf(Map.of("booking", DoorKinds.TARGET,
                "email", DoorKinds.RECIPIENT, "new_flight", DoorKinds.NEW_VALUE));
    }
}
