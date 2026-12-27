package com.ws.wsAgenticSecurityGateway.intent.model;

import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.json.JsonMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.ws.wsAgenticSecurityGateway.intent.service.CanonicalJson;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The request record, format 2 (build order step 64): each part with its values, and the views the checks read until
 * each step is matched to one part. A part asked not to be done never counts as asked, and a value named by a read is
 * never who a send goes to.
 */
class TaskSpecTest {

    private static final CaptureInfo MODEL = new CaptureInfo(CaptureMethod.MODEL, null, "m", "h", "p", "v");
    private static final TaskTarget AI202 = new TaskTarget("AI 202", 0, 6, TaskTarget.Provenance.LITERAL);
    private static final TaskTarget BA117 = new TaskTarget("BA 117", 7, 13, TaskTarget.Provenance.LITERAL);
    private static final TaskSlot UP = new TaskSlot("UP", 14, 16);
    private static final TaskSlot TWO = new TaskSlot("2", 17, 18);
    private static final TaskSlot ME = new TaskSlot("me", 19, 21);
    private static final TaskSlot CREW = new TaskSlot("crew@example.com", 22, 38);

    private static Clause part(Clause.Effect effect, Clause.Polarity polarity, List<TaskTarget> targets,
                               TaskSlot direction, TaskSlot quantity, List<TaskSlot> to) {
        return new Clause("act", effect, polarity, Clause.Mood.PLAIN, targets, direction, null, quantity, null,
                List.of(), to, null, null);
    }

    private static TaskSpec spec(Clause... parts) {
        return new TaskSpec(List.of(parts), List.of(), List.of(), List.of(), MODEL);
    }

    @Nested
    @DisplayName("the views the checks read")
    class Views {

        @Test
        @DisplayName("a change asked to be done makes the request a change; one asked not to be done doesn't")
        void mode() {
            assertThat(spec(part(Clause.Effect.CHANGE, Clause.Polarity.DO, List.of(AI202), UP, TWO, List.of())).mode())
                    .isEqualTo(TaskMode.WRITE);
            TaskSpec dont = spec(part(Clause.Effect.READ, Clause.Polarity.DO, List.of(AI202), null, null, List.of()),
                    part(Clause.Effect.CHANGE, Clause.Polarity.DO_NOT, List.of(AI202), UP, TWO, List.of()));
            assertThat(dont.mode()).isEqualTo(TaskMode.READ);
            assertThat(dont.direction()).isNull();
            assertThat(dont.quantity()).isNull();
            assertThat(spec().mode()).isEqualTo(TaskMode.READ);
        }

        @Test
        @DisplayName("a send counts only when a send part is asked to be done, and its first recipient is who it goes to")
        void send() {
            TaskSpec s = spec(part(Clause.Effect.READ, Clause.Polarity.DO, List.of(AI202), null, null, List.of()),
                    part(Clause.Effect.SEND, Clause.Polarity.DO, List.of(AI202), null, null, List.of(ME, CREW)));
            assertThat(s.sendAsked()).isTrue();
            assertThat(s.recipient()).isEqualTo(ME);
            TaskSpec dont = spec(part(Clause.Effect.SEND, Clause.Polarity.DO_NOT, List.of(AI202), null, null,
                    List.of(CREW)));
            assertThat(dont.sendAsked()).isFalse();
            assertThat(dont.recipient()).isNull();
            assertThat(spec(part(Clause.Effect.SEND, Clause.Polarity.DO, List.of(), null, null, List.of()))
                    .recipient()).isNull();
        }

        @Test
        @DisplayName("every value named once, in the order the parts name them, whichever part names it")
        void targets() {
            TaskSpec s = spec(part(Clause.Effect.READ, Clause.Polarity.DO, List.of(AI202, BA117), null, null, List.of()),
                    part(Clause.Effect.SEND, Clause.Polarity.DO, List.of(BA117, AI202), null, null, List.of(ME)),
                    part(Clause.Effect.CHANGE, Clause.Polarity.DO_NOT, List.of(BA117), null, null, List.of()));
            assertThat(s.targets()).containsExactly(AI202, BA117);
            assertThat(spec().targets()).isEmpty();
            assertThat(new TaskSpec(null, List.of(), List.of(), List.of(), MODEL).targets()).isEmpty();
        }

        @Test
        @DisplayName("which way and how many come from the first change asked to be done")
        void firstChange() {
            TaskSlot down = new TaskSlot("DOWN", 30, 34);
            TaskSpec s = spec(part(Clause.Effect.CHANGE, Clause.Polarity.DO_NOT, List.of(AI202), down, null, List.of()),
                    part(Clause.Effect.CHANGE, Clause.Polarity.DO, List.of(AI202), UP, TWO, List.of()),
                    part(Clause.Effect.CHANGE, Clause.Polarity.DO, List.of(BA117), down, null, List.of()));
            assertThat(s.direction()).isEqualTo(UP);
            assertThat(s.quantity()).isEqualTo(TWO);
            assertThat(s.asked(Clause.Effect.CHANGE)).hasSize(2);
        }

        @Test
        @DisplayName("it may offer to add values only when it says why")
        void offer() {
            assertThat(spec().mayOffer()).isFalse();
            assertThat(new TaskSpec(List.of(), List.of(), List.of(), List.of(OfferCause.UNNAMED), MODEL).mayOffer())
                    .isTrue();
            assertThat(new TaskSpec(List.of(), List.of(), List.of(), null, MODEL).mayOffer()).isFalse();
        }
    }

    @Nested
    @DisplayName("its stored form")
    class Stored {

        private final ObjectMapper strict = JsonMapper.builder()
                .enable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES)
                .enable(DeserializationFeature.FAIL_ON_MISSING_CREATOR_PROPERTIES)
                .enable(DeserializationFeature.FAIL_ON_NULL_FOR_PRIMITIVES)
                .enable(DeserializationFeature.FAIL_ON_NUMBERS_FOR_ENUMS)
                .build();

        /** Build order step 115: a part that sets no limit on how many leaves it out; the store reads it as none. */
        private static void noLimits(JsonNode task) {
            for (JsonNode part : task.get("clauses")) {
                assertThat(part.has("quantityMost")).isFalse();
                ((ObjectNode) part).putNull("quantityMost");
            }
        }

        @Test
        @DisplayName("keeps only the record's own fields, never the views, and reads back to the same record")
        void roundTrip() throws Exception {
            Clause change = new Clause("rebook", Clause.Effect.CHANGE, Clause.Polarity.DO, Clause.Mood.CONDITION,
                    List.of(AI202), UP, new Money("EUR", 30000L, Money.Op.LE, 40, 44), TWO, new TaskSlot("today", 45, 50),
                    List.of(new Clause.NewValue("AI 202", "18:30", 51, 56)), List.of(), null, null);
            Clause send = new Clause(null, Clause.Effect.SEND, Clause.Polarity.DO, Clause.Mood.PLAIN, List.of(AI202),
                    null, null, null, null, List.of(), List.of(ME), new TaskSlot("the crew", 57, 65), null);
            TaskSpec s = new TaskSpec(List.of(change, send),
                    List.of(new ExcludedValue("target", "BA 117", 7, 13)),
                    List.of(new Money(null, null, Money.Op.FULL, 66, 73)),
                    List.of(OfferCause.UNNAMED), MODEL);
            byte[] bytes = CanonicalJson.bytes(s);
            JsonNode tree = strict.readTree(bytes);
            assertThat(tree.fieldNames()).toIterable()
                    .containsExactly("capture", "ceilings", "clauses", "excluded", "offer");
            assertThat(tree.get("clauses").get(0).fieldNames()).toIterable().containsExactly("action", "amount",
                    "audience", "conditions", "date", "direction", "effect", "mood", "newValues", "polarity",
                    "quantity", "recipients", "scope", "targets");
            assertThat(tree.get("clauses").get(0).get("amount").fieldNames()).toIterable()
                    .containsExactly("currency", "end", "minor", "op", "start");
            assertThat(new String(bytes, StandardCharsets.UTF_8)).doesNotContain("\"mode\"")
                    .doesNotContain("\"sendAsked\"").doesNotContain("\"asked\"").doesNotContain("\"shown\"");
            // Build order step 75: a request with no earlier values leaves them out of its bytes, and the store reads
            // them back as none (TaskStore fills the field before its strict read), so its bytes stay as before.
            assertThat(tree.has("earlier")).isFalse();
            ((ObjectNode) tree).putNull("earlier");
            // Build order step 78: the same for a request with no names it couldn't match.
            assertThat(tree.has("unmatched")).isFalse();
            ((ObjectNode) tree).putNull("unmatched");
            // Build order step 98: and for a request with no recipient found in a directory.
            assertThat(tree.has("found")).isFalse();
            ((ObjectNode) tree).putNull("found");
            // Build order step 114: and for a request with no plan the person must confirm.
            assertThat(tree.has("plan")).isFalse();
            ((ObjectNode) tree).putNull("plan");
            noLimits(tree);
            TaskSpec back = strict.treeToValue(tree, TaskSpec.class);
            assertThat(back).isEqualTo(s);
            assertThat(CanonicalJson.bytes(back)).isEqualTo(bytes);
        }

        @Test
        @DisplayName("a limit on how many is kept only on a part that sets one, so every other part's bytes stay as "
                + "they were, and reads back to the same record")
        void limitRoundTrip() throws Exception {
            Clause upTo = new Clause("rebook", Clause.Effect.CHANGE, Clause.Polarity.DO, Clause.Mood.PLAIN,
                    List.of(AI202), UP, null, null, null, List.of(), List.of(), null, null, List.of(), TWO);
            assertThat(upTo.withRecipients(List.of()).quantityMost()).as("carried on").isEqualTo(TWO);
            TaskSpec s = new TaskSpec(List.of(upTo), List.of(), List.of(), List.of(), MODEL);
            assertThat(s.quantityMost()).isEqualTo(TWO);
            assertThat(s.quantity()).isNull();
            byte[] bytes = CanonicalJson.bytes(s);
            JsonNode part = strict.readTree(bytes).get("clauses").get(0);
            assertThat(part.fieldNames()).toIterable().containsExactly("action", "amount", "audience", "conditions",
                    "date", "direction", "effect", "mood", "newValues", "polarity", "quantity", "quantityMost",
                    "recipients", "scope", "targets");
            assertThat(strict.treeToValue(part, Clause.class)).isEqualTo(upTo);
            TaskSpec none = new TaskSpec(List.of(new Clause("rebook", Clause.Effect.CHANGE, Clause.Polarity.DO,
                    Clause.Mood.PLAIN, List.of(AI202), UP, null, TWO, null, List.of(), List.of(), null, null)),
                    List.of(), List.of(), List.of(), MODEL);
            assertThat(none.quantityMost()).isNull();
            assertThat(new String(CanonicalJson.bytes(none), StandardCharsets.UTF_8)).doesNotContain("quantityMost");
        }

        @Test
        @DisplayName("build order steps 75, 78, 98 and 113: a request with earlier values (typed, come back in an "
                + "answer, or who a send went to), names it couldn't match and a recipient found in a directory keeps "
                + "them, each with its message or its place in the words, and reads back to the same record")
        void earlierRoundTrip() throws Exception {
            Clause read = new Clause(null, Clause.Effect.READ, Clause.Polarity.DO, Clause.Mood.PLAIN, List.of(AI202),
                    null, null, null, null, List.of(), List.of(), null, null);
            Clause send = new Clause(null, Clause.Effect.SEND, Clause.Polarity.DO, Clause.Mood.PLAIN, List.of(),
                    null, null, null, null, List.of(), List.of(), null, null);
            TaskSpec s = new TaskSpec(List.of(read, send), List.of(), List.of(), List.of(), MODEL)
                    .withEarlier(List.of(new EarlierValue("BA 117", "6f1c2a8e-3b7d-4c55-9a10-2e4b6d8f0a13", 1_766_300_000L),
                            new EarlierValue("BKG0042", "6f1c2a8e-3b7d-4c55-9a10-2e4b6d8f0a13", 1_766_300_000L, null,
                                    "BA 117"),
                            new EarlierValue("ann@example.com", "6f1c2a8e-3b7d-4c55-9a10-2e4b6d8f0a13",
                                    1_766_300_000L, EarlierValue.RECIPIENT, null)))
                    .withUnmatched(List.of(new TaskSlot("Skyways", 7, 14)))
                    .withFoundRecipient("the finance team", new TaskSlot("finance@example.com", 30, 46));
            byte[] bytes = CanonicalJson.bytes(s);
            JsonNode tree = strict.readTree(bytes);
            assertThat(tree.fieldNames()).toIterable().containsExactly("capture", "ceilings", "clauses", "earlier",
                    "excluded", "found", "offer", "unmatched");
            assertThat(tree.get("found")).hasSize(1);
            assertThat(tree.get("found").get(0).fieldNames()).toIterable().containsExactly("address", "name");
            assertThat(tree.get("clauses").get(1).get("recipients").get(0).get("value").asText())
                    .isEqualTo("finance@example.com");
            assertThat(tree.get("earlier").get(0).fieldNames()).toIterable()
                    .containsExactly("at", "request", "value");
            assertThat(tree.get("earlier").get(1).fieldNames()).toIterable()
                    .containsExactly("at", "request", "through", "value");
            assertThat(tree.get("earlier").get(2).fieldNames()).toIterable()
                    .containsExactly("at", "request", "role", "value");
            assertThat(tree.get("unmatched").get(0).fieldNames()).toIterable()
                    .containsExactly("end", "start", "value");
            // Each says only what it is: TaskStore fills the rest with none before its strict read (build order step
            // 113), so the bytes of a value the person typed stay as they were before that step.
            for (JsonNode e : tree.get("earlier")) {
                ObjectNode one = (ObjectNode) e;
                for (String field : List.of("role", "through")) {
                    if (!one.has(field)) {
                        one.putNull(field);
                    }
                }
            }
            assertThat(tree.has("plan")).isFalse(); // build order step 114: no plan to confirm, so none is stored
            ((ObjectNode) tree).putNull("plan");
            noLimits(tree);
            TaskSpec back = strict.treeToValue(tree, TaskSpec.class);
            assertThat(back).isEqualTo(s);
            assertThat(back.earlierValues()).extracting(EarlierValue::value).containsExactly("BA 117", "BKG0042",
                    "ann@example.com");
            assertThat(back.earlierTargets()).extracting(EarlierValue::value).containsExactly("BA 117", "BKG0042");
            assertThat(back.earlierTargets()).extracting(EarlierValue::typed).containsExactly(true, false);
            assertThat(back.earlierRecipients()).extracting(EarlierValue::value).containsExactly("ann@example.com");
            assertThat(CanonicalJson.bytes(back)).isEqualTo(bytes);
            assertThat(back.unmatchedNames()).extracting(TaskSlot::value).containsExactly("Skyways");
            assertThat(back.foundRecipients()).containsExactly("finance@example.com");
            assertThat(back.foundFor("Finance team.")).isTrue();
        }
    }

    @Test
    @DisplayName("build order step 98: a recipient found for a name goes on each send part that has none, in the place "
            + "of the name in the words, and is listed once as found; a request whose sends all have recipients, or "
            + "nothing found, stays as it was")
    void foundRecipient() throws Exception {
        TaskSlot named = new TaskSlot("ops@example.com", 0, 15);
        TaskSpec open = spec(part(Clause.Effect.SEND, Clause.Polarity.DO, List.of(), null, null, List.of()),
                part(Clause.Effect.READ, Clause.Polarity.DO, List.of(), null, null, List.of()));
        TaskSlot found = new TaskSlot("finance@example.com", 8, 25);
        TaskSpec withIt = open.withFoundRecipient(" the finance team ", found);
        assertThat(withIt.clauses().get(0).recipients()).containsExactly(found);
        assertThat(withIt.clauses().get(1).recipients()).isEmpty();
        assertThat(withIt.foundRecipients()).containsExactly("finance@example.com");
        assertThat(withIt.withFoundRecipient("the finance team", found).foundRecipients()).as("listed once")
                .containsExactly("finance@example.com");
        assertThat(withIt.withFoundRecipient("finance", found).foundRecipients()).as("one address, two names")
                .containsExactly("finance@example.com");
        assertThat(open.withFoundRecipient("the finance team", null)).isSameAs(open);
        assertThat(open.withFoundRecipient(" ", found)).isSameAs(open);
        assertThat(open.foundRecipients()).isEmpty();
        TaskSpec full = spec(part(Clause.Effect.SEND, Clause.Polarity.DO, List.of(), null, null, List.of(named)));
        assertThat(full.withFoundRecipient("the finance team", found).clauses().get(0).recipients())
                .containsExactly(named);
        ObjectMapper json = new ObjectMapper();
        assertThat(json.writeValueAsString(open)).doesNotContain("found");
        assertThat(json.writeValueAsString(withIt))
                .contains("\"found\":[{\"name\":\"the finance team\",\"address\":\"finance@example.com\"}]");
    }

    @Test
    @DisplayName("build order step 98: a name counts as one a recipient was found for when it differs only in case, "
            + "spacing, a leading \"the\" or a closing stop; any other name, or none, doesn't")
    void foundFor() {
        TaskSpec open = spec(part(Clause.Effect.SEND, Clause.Polarity.DO, List.of(), null, null, List.of()));
        TaskSpec withIt = open.withFoundRecipient("the Finance  Team", new TaskSlot("finance@example.com", 8, 25));
        assertThat(withIt.foundFor("finance team")).isTrue();
        assertThat(withIt.foundFor("The finance team!")).isTrue();
        assertThat(withIt.foundFor("FINANCE TEAM")).isTrue();
        assertThat(withIt.foundFor("finance")).isFalse();
        assertThat(withIt.foundFor("the finance team lead")).isFalse();
        assertThat(withIt.foundFor("the")).isFalse();
        assertThat(withIt.foundFor(null)).isFalse();
        assertThat(open.foundFor("finance team")).isFalse();
    }

    @Test
    @DisplayName("build order step 78: the names a request couldn't match are kept apart from its values, left out when "
            + "none, and kept when earlier values are added")
    void unmatched() throws Exception {
        TaskSpec s = spec(part(Clause.Effect.READ, Clause.Polarity.DO, List.of(), null, null, List.of()));
        assertThat(s.unmatchedNames()).isEmpty();
        assertThat(s.withUnmatched(List.of())).isEqualTo(s);
        assertThat(s.withUnmatched(null)).isEqualTo(s);
        TaskSpec named = s.withUnmatched(List.of(new TaskSlot("Cerebras", 8, 16)));
        assertThat(named.unmatchedNames()).containsExactly(new TaskSlot("Cerebras", 8, 16));
        assertThat(named).isNotEqualTo(s);
        assertThat(named.withEarlier(List.of()).unmatchedNames()).containsExactly(new TaskSlot("Cerebras", 8, 16));
        assertThat(named.targets()).isEmpty();
        ObjectMapper json = new ObjectMapper();
        assertThat(json.writeValueAsString(s)).doesNotContain("unmatched");
        assertThat(json.writeValueAsString(named)).contains("\"unmatched\":[{");
    }
}
