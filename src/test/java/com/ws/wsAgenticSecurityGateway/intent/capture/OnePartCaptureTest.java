package com.ws.wsAgenticSecurityGateway.intent.capture;

import com.ws.wsAgenticSecurityGateway.intent.kind.DoorKinds;
import com.ws.wsAgenticSecurityGateway.intent.kind.TestKinds;
import com.ws.wsAgenticSecurityGateway.intent.model.CaptureInfo;
import com.ws.wsAgenticSecurityGateway.intent.model.CaptureMethod;
import com.ws.wsAgenticSecurityGateway.intent.model.Clause;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSpec;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskTarget;
import com.ws.wsAgenticSecurityGateway.intent.pack.PackFile;
import com.ws.wsAgenticSecurityGateway.intent.pack.PackStore;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Build order step 84: a change or a send is tied to the one part of the request it belongs to. The gateway reads, by
 * code, the new value each change sets and the group each send tells, and ties each to the values the person named it
 * with; it ties nothing when the words don't say which goes with which. Read here at the airline desk test pack, whose
 * forms read a gate change's new gate and a notice's group.
 */
class OnePartCaptureTest {

    private static final CaptureInfo INFO = new CaptureInfo(CaptureMethod.MODEL, null, "test-model", "hash", "p", "v");
    private static final CaptureForm FORM = CaptureFormGeneratorTest.gen().form(PackStore.formItemsOf(
            PackFile.read(CaptureFormGeneratorTest.resource(TestKinds.AIRLINE_DESK))));
    private static final DoorKinds AIRLINE = TestKinds.airlineDesk();

    private final CaptureValidator validator = new CaptureValidator(10);

    /** The request read from these words, with a reader that answered this mode, these flights and a send or not. */
    private TaskSpec read(String words, String mode, boolean send, String... flights) {
        StringBuilder targets = new StringBuilder();
        for (String f : flights) {
            targets.append(targets.length() > 0 ? "," : "").append("{\"value\":\"").append(f.replace(" ", ""))
                    .append("\",\"quote\":\"").append(f).append("\"}");
        }
        StringBuilder model = new StringBuilder("{\"").append(FORM.fieldOf(CaptureForm.MODE)).append("\":\"")
                .append(FORM.modeWord(mode)).append("\",\"").append(FORM.fieldOf(CaptureForm.TARGETS))
                .append("\":[").append(targets).append("]");
        if (FORM.fieldOf(CaptureForm.UNNAMED) != null) {
            model.append(",\"").append(FORM.fieldOf(CaptureForm.UNNAMED)).append("\":false");
        }
        if (FORM.fieldOf(CaptureForm.SEND) != null) {
            model.append(",\"").append(FORM.fieldOf(CaptureForm.SEND)).append("\":").append(send);
        }
        model.append('}');
        CaptureValidator.Validated v = validator.validate(words, FORM.read(model.toString()), INFO, AIRLINE, 0,
                Map.of(), TestCues.words(TestKinds.AIRLINE_DESK));
        assertThat(v.spec()).as("read %s from %s (%s, %s)", words, model, v.fallbackCause(), v.drops()).isNotNull();
        return v.spec();
    }

    /** Each change part as "targets -> new values", in order. */
    private static List<String> changes(TaskSpec s) {
        return parts(s, Clause.Effect.CHANGE);
    }

    private static List<String> parts(TaskSpec s, Clause.Effect effect) {
        List<String> out = new ArrayList<>();
        for (Clause c : s.clauses()) {
            if (c.effect() != effect) {
                continue;
            }
            StringBuilder b = new StringBuilder();
            for (TaskTarget t : c.targets()) {
                b.append(b.length() > 0 ? "," : "").append(t.value());
            }
            b.append(" ->");
            if (effect == Clause.Effect.CHANGE) {
                for (Clause.NewValue v : c.newValues()) {
                    b.append(' ').append(v.target()).append('=').append(v.value());
                }
            } else {
                b.append(' ').append(c.audience() == null ? "-" : c.audience().value());
            }
            out.add(b.toString());
        }
        return out;
    }

    @Test
    @DisplayName("'move AI202 to B12 and AI305 to C4': two changes, each with its own flight and its own new gate, "
            + "read from the words by code")
    void twoChangesInOneMessage() {
        String words = "move AI202 to B12 and AI305 to C4";
        TaskSpec s = read(words, "CHANGE", false, "AI202", "AI305");
        assertThat(changes(s)).containsExactly("AI202 -> AI202=B12", "AI305 -> AI305=C4");
        Clause.NewValue b12 = s.clauses().get(0).newValues().get(0);
        assertThat(words.substring(b12.start(), b12.end())).isEqualTo("B12");
    }

    @Test
    @DisplayName("the new value first, and two flights joined to one gate: each flight takes the gate named with it")
    void valueFirstAndJoined() {
        assertThat(changes(read("reassign gate B12 to AI202, and gate C4 to AI305 and BA117", "CHANGE", false,
                "AI202", "AI305", "BA117")))
                .containsExactly("AI202 -> AI202=B12", "AI305,BA117 -> AI305=C4 BA117=C4");
        assertThat(changes(read("move AI202 and AI305 to gate B12", "CHANGE", false, "AI202", "AI305")))
                .containsExactly("AI202,AI305 -> AI202=B12 AI305=B12");
    }

    @Test
    @DisplayName("words that don't say which gate goes with which tie nothing: the flights are changed with no new "
            + "value, which a change setting one asks the person about")
    void unclearTiesNothing() {
        assertThat(changes(read("move AI202 to B12, not C4", "CHANGE", false, "AI202")))
                .as("a sentence with a ruled-out value ties none of its values").containsExactly("AI202 ->");
        assertThat(changes(read("move AI202 to B12. Then move AI202 to C4.", "CHANGE", false, "AI202")))
                .as("one flight given two gates gets neither").containsExactly("AI202 ->");
        assertThat(changes(read("move AI202", "CHANGE", false, "AI202"))).containsExactly("AI202 ->");
    }

    @Test
    @DisplayName("'tell the crew of AI202 and the passengers of AI305': two notices, each with its own group")
    void twoNotices() {
        TaskSpec s = read("tell the crew of AI202 and the passengers of AI305", "READ", true, "AI202", "AI305");
        assertThat(parts(s, Clause.Effect.SEND)).containsExactly("AI202 -> CREW", "AI305 -> PASSENGERS");
        assertThat(parts(read("notify AI202 cabin crew", "READ", true, "AI202"), Clause.Effect.SEND))
                .as("a choice's other words name it too").containsExactly("AI202 -> CREW");
        assertThat(parts(read("alert everyone about AI202", "READ", true, "AI202"), Clause.Effect.SEND))
                .as("no group named: one send with none").containsExactly("AI202 -> -");
        assertThat(parts(read("tell the crew and the passengers of AI202", "READ", true, "AI202"),
                Clause.Effect.SEND)).as("one flight, two groups: a notice to each")
                .containsExactly("AI202 -> CREW", "AI202 -> PASSENGERS");
    }

    @Test
    @DisplayName("'move AI202 to B12 and tell the crew of AI305': a change and a notice in one sentence, each part read "
            + "on its own, so the crew is told about AI305, not AI202 (build order step 106)")
    void changeAndNoticeInOneSentence() {
        TaskSpec s = read("move AI202 to B12 and tell the crew of AI305", "CHANGE", true, "AI202", "AI305");
        assertThat(changes(s)).containsExactlyInAnyOrder("AI202 -> AI202=B12", "AI305 ->");
        assertThat(parts(s, Clause.Effect.SEND)).containsExactlyInAnyOrder("AI305 -> CREW", "AI202 -> -");
        assertThat(parts(read("tell the crew and notify the passengers of AI202", "READ", true, "AI202"),
                Clause.Effect.SEND)).as("a part with no flight of its own shares the next part's")
                .containsExactly("AI202 -> CREW", "AI202 -> PASSENGERS");
    }

    /** Build order step 106: the customer support config pack the gateway ships. */
    private static final String SUPPORT = "intent/packs/support/pack.json";

    @Test
    @DisplayName("the shipped support config pack, 'Refund the duplicate charge PAY-90312 of $84 and reply to the "
            + "customer on T-10482' as the request reader read it live: the reply tells the customer about the ticket, "
            + "not the payment (build order step 106)")
    void supportRefundAndReply() {
        CaptureForm form = CaptureFormGeneratorTest.gen().form(PackStore.formItemsOf(
                PackFile.read(CaptureFormGeneratorTest.resource(SUPPORT))));
        String words = "Refund the duplicate charge PAY-90312 of $84 and reply to the customer on T-10482";
        String model = "{\"mode\":\"CHANGE\",\"targets\":[{\"quote\":\"PAY-90312\",\"value\":\"PAY-90312\"},"
                + "{\"quote\":\"T-10482\",\"value\":\"T-10482\"}],\"unnamedTargets\":false,"
                + "\"direction\":{\"value\":\"DUPLICATE\",\"quote\":\"duplicate\"},\"sendAsked\":true}";
        CaptureValidator.Validated v = validator.validate(words, form.read(model), INFO, TestKinds.of(SUPPORT), 0,
                Map.of(), TestCues.words(SUPPORT));
        assertThat(v.spec()).as("read %s (%s, %s)", model, v.fallbackCause(), v.drops()).isNotNull();
        assertThat(parts(v.spec(), Clause.Effect.SEND)).containsExactlyInAnyOrder("T-10482 -> REQUESTER",
                "PAY-90312 -> -");
    }

    @Test
    @DisplayName("a gate in a read is a value of the request, not a change: nothing is tied when nothing is changed")
    void readTiesNothing() {
        TaskSpec s = read("is AI202 at gate B12?", "READ", false, "AI202");
        assertThat(changes(s)).isEmpty();
        assertThat(parts(s, Clause.Effect.SEND)).isEmpty();
    }
}
