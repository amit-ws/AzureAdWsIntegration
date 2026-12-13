package com.ws.wsAgenticSecurityGateway.audit.service;

import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.fasterxml.jackson.databind.node.TextNode;
import com.ws.wsAgenticSecurityGateway.audit.entity.GatewayAuditLog;
import com.ws.wsAgenticSecurityGateway.audit.entity.PdpAuditLog;
import jakarta.persistence.Column;
import jakarta.persistence.Transient;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.util.Arrays;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Every text column of a record is fitted to its own length, as the record's own column definitions give it (M1,
 * fifth review). The lengths are written out in {@link AuditColumns}, so a column added or resized without it would
 * again let an overlong value lose the record: this reads the definitions themselves and checks each one.
 */
class AuditColumnsTest {

    private static final int OVERLONG = 5000;
    /** JPA's length for a column that doesn't set one. */
    private static final int DEFAULT_LENGTH = 255;

    private static List<Field> textColumns(Class<?> record) {
        return Arrays.stream(record.getDeclaredFields())
                .filter(f -> f.getType() == String.class)
                .filter(f -> !Modifier.isStatic(f.getModifiers()) && f.getAnnotation(Transient.class) == null)
                .peek(f -> f.setAccessible(true))
                .toList();
    }

    private static void fit(Object record) {
        if (record instanceof GatewayAuditLog row) {
            AuditColumns.fit(row);
        } else {
            AuditColumns.fit((PdpAuditLog) record);
        }
    }

    private static boolean unbounded(Field column) {
        Column definition = column.getAnnotation(Column.class);
        return definition != null && definition.columnDefinition().equalsIgnoreCase("text");
    }

    private static int lengthOf(Field column) {
        Column definition = column.getAnnotation(Column.class);
        return definition == null ? DEFAULT_LENGTH : definition.length();
    }

    @ParameterizedTest
    @ValueSource(classes = {GatewayAuditLog.class, PdpAuditLog.class})
    @DisplayName("each text column is cut to the length its definition gives, and an unbounded one is left whole")
    void eachColumnIsCutToItsOwnLength(Class<?> table) throws Exception {
        Object record = table.getDeclaredConstructor().newInstance();
        List<Field> columns = textColumns(table);
        assertThat(columns).as("the record's text columns").hasSizeGreaterThan(10);
        for (Field column : columns) {
            column.set(record, "x".repeat(OVERLONG));
        }

        fit(record);

        for (Field column : columns) {
            assertThat((String) column.get(record)).as(table.getSimpleName() + "." + column.getName())
                    .hasSize(unbounded(column) ? OVERLONG : lengthOf(column));
        }
    }

    @ParameterizedTest
    @ValueSource(classes = {GatewayAuditLog.class, PdpAuditLog.class})
    @DisplayName("no text column keeps a NUL")
    void noColumnKeepsANul(Class<?> table) throws Exception {
        Object record = table.getDeclaredConstructor().newInstance();
        List<Field> columns = textColumns(table);
        for (Field column : columns) {
            column.set(record, "a\u0000b");
        }

        fit(record);

        for (Field column : columns) {
            assertThat((String) column.get(record)).as(table.getSimpleName() + "." + column.getName())
                    .isEqualTo("a�b");
        }
    }

    @Test
    @DisplayName("the JSON a record was given is never changed: what's saved is a copy, with the cut values in it")
    void theJsonGivenIsNeverChanged() {
        ObjectNode given = JsonNodeFactory.instance.objectNode().put("name", "quote");
        String before = given.toString();
        GatewayAuditLog gateway = GatewayAuditLog.builder().agentName("a".repeat(300)).requestPayload(given).build();
        PdpAuditLog ledger = PdpAuditLog.builder().pdpSubject("s".repeat(300)).pdpContext(given).build();

        AuditColumns.fit(gateway);
        AuditColumns.fit(ledger);

        assertThat(given.toString()).as("the JSON both records were given").isEqualTo(before);
        assertThat(gateway.getRequestPayload().path(AuditColumns.CUT_KEY).fieldNames()).toIterable()
                .containsExactly("agent_name");
        assertThat(ledger.getPdpContext().path(AuditColumns.CUT_KEY).fieldNames()).toIterable()
                .containsExactly("pdp_subject");
    }

    @Test
    @DisplayName("a NUL is replaced in a copy, never in the JSON a record was given")
    void aNulIsReplacedInACopy() {
        ObjectNode given = JsonNodeFactory.instance.objectNode().put("na\u0000me", "quo\u0000te");
        String before = given.toString();
        GatewayAuditLog gateway = GatewayAuditLog.builder().requestPayload(given).build();

        AuditColumns.fit(gateway);

        assertThat(given.toString()).isEqualTo(before);
        assertThat(gateway.getRequestPayload().path("na\uFFFDme").asText()).isEqualTo("quo\uFFFDte");
    }

    @Test
    @DisplayName("a sender's own top-level \"valuesCutToFit\" is moved aside, so the record's marker is only ever the "
            + "gateway's, and nothing the sender sent is lost")
    void aSendersOwnMarkerIsMovedAside() {
        ObjectNode given = JsonNodeFactory.instance.objectNode().put("method", "tools/call");
        given.putObject(AuditColumns.CUT_KEY).put("request_id", "a-request-that-never-was");
        given.put(AuditColumns.SENT_CUT_KEY, "also sent");
        String before = given.toString();

        GatewayAuditLog untouched = GatewayAuditLog.builder().requestPayload(given).build();
        AuditColumns.fit(untouched);
        assertThat(untouched.getRequestPayload().has(AuditColumns.CUT_KEY)).as("nothing was cut").isFalse();
        assertThat(untouched.getRequestPayload().path(AuditColumns.SENT_CUT_KEY).asText()).isEqualTo("also sent");
        assertThat(untouched.getRequestPayload().path("valuesCutToFit(sent 2)").path("request_id").asText())
                .isEqualTo("a-request-that-never-was");

        GatewayAuditLog cut = GatewayAuditLog.builder().agentName("a".repeat(300)).requestPayload(given).build();
        AuditColumns.fit(cut);
        assertThat(cut.getRequestPayload().path(AuditColumns.CUT_KEY).fieldNames()).toIterable()
                .as("only what the gateway cut").containsExactly("agent_name");
        assertThat(cut.getRequestPayload().path("valuesCutToFit(sent 2)").path("request_id").asText())
                .isEqualTo("a-request-that-never-was");

        PdpAuditLog ledger = PdpAuditLog.builder().pdpContext(given).build();
        AuditColumns.fit(ledger);
        assertThat(ledger.getPdpContext().has(AuditColumns.CUT_KEY)).isFalse();

        assertThat(given.toString()).as("the JSON the records were given").isEqualTo(before);
    }

    @Test
    @DisplayName("the values cut are kept whatever the JSON's shape: a list or a single value is kept whole beside "
            + "them, and left as it is when nothing was cut")
    void cutValuesAreKeptWhateverTheJsonsShape() {
        ArrayNode batch = JsonNodeFactory.instance.arrayNode().add("first").add("second");
        GatewayAuditLog listed = GatewayAuditLog.builder().agentName("a".repeat(300)).requestPayload(batch).build();
        AuditColumns.fit(listed);
        assertThat(listed.getRequestPayload().path(AuditColumns.CUT_KEY).path("agent_name").asText())
                .isEqualTo("a".repeat(300));
        assertThat(listed.getRequestPayload().path(AuditColumns.PAYLOAD_KEY)).isEqualTo(batch);

        PdpAuditLog single = PdpAuditLog.builder().pdpSubject("s".repeat(300))
                .pdpContext(TextNode.valueOf("just text")).build();
        AuditColumns.fit(single);
        assertThat(single.getPdpContext().path(AuditColumns.CUT_KEY).has("pdp_subject")).isTrue();
        assertThat(single.getPdpContext().path(AuditColumns.PAYLOAD_KEY).asText()).isEqualTo("just text");

        GatewayAuditLog whole = GatewayAuditLog.builder().requestPayload(batch).build();
        AuditColumns.fit(whole);
        assertThat(whole.getRequestPayload()).as("nothing cut: as it was").isEqualTo(batch);
    }
}
