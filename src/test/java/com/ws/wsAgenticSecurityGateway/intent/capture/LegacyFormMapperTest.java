package com.ws.wsAgenticSecurityGateway.intent.capture;

import com.ws.wsAgenticSecurityGateway.intent.model.CaptureInfo;
import com.ws.wsAgenticSecurityGateway.intent.model.CaptureMethod;
import com.ws.wsAgenticSecurityGateway.intent.model.Clause;
import com.ws.wsAgenticSecurityGateway.intent.model.Money;
import com.ws.wsAgenticSecurityGateway.intent.model.OfferCause;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskMode;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSlot;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSpec;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskTarget;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.EnumSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The temporary mapper (build order step 64): today's reading of a request becomes the request record's parts, with
 * nothing guessed and every decision the same as before.
 */
class LegacyFormMapperTest {

    private static final CaptureInfo MODEL = new CaptureInfo(CaptureMethod.MODEL, null, "m", "h", "p", "v");
    private static final TaskTarget AI202 = new TaskTarget("AI 202", 7, 13, TaskTarget.Provenance.LITERAL);
    private static final TaskTarget BA117 = new TaskTarget("BA 117", 18, 24, TaskTarget.Provenance.LITERAL);
    private static final Map<String, String> ACTIONS = Map.of("read", "look-up", "change", "change-seats",
            "send", "send-itinerary");

    private static TaskSpec map(TaskMode mode, List<TaskTarget> targets, TaskSlot direction, TaskSlot quantity,
                                boolean send, TaskSlot to, Set<OfferCause> offer, List<Money> amounts) {
        return LegacyFormMapper.map(new LegacyFormMapper.Reading(mode, targets, direction, quantity, send, to, offer,
                amounts), ACTIONS, MODEL);
    }

    @Test
    @DisplayName("a read is one read part with every value named, through the door's read action, asked outright")
    void read() {
        TaskSpec s = map(TaskMode.READ, List.of(AI202, BA117), null, null, false, null, Set.of(), List.of());
        assertThat(s.clauses()).containsExactly(new Clause("look-up", Clause.Effect.READ, Clause.Polarity.DO,
                Clause.Mood.PLAIN, List.of(AI202, BA117), null, null, null, null, List.of(), List.of(), null, null));
        assertThat(s.excluded()).isEmpty();
        assertThat(s.offer()).isEmpty();
        assertThat(s.mode()).isEqualTo(TaskMode.READ);
        assertThat(s.sendAsked()).isFalse();
        assertThat(s.mayOffer()).isFalse();
        assertThat(s.capture()).isEqualTo(MODEL);
    }

    @Test
    @DisplayName("a change with a send is a change part (which way, how many) and a send part (to whom), each carrying "
            + "every value: today's reader doesn't pair values with parts")
    void changeAndSend() {
        TaskSlot down = new TaskSlot("DOWN", 0, 6);
        TaskSlot two = new TaskSlot("2", 30, 31);
        TaskSlot me = new TaskSlot("me", 40, 42);
        Money cap = new Money("EUR", 30000L, Money.Op.LE, 50, 54);
        TaskSpec s = map(TaskMode.WRITE, List.of(AI202), down, two, true, me, Set.of(), List.of(cap));
        assertThat(s.clauses()).hasSize(2);
        Clause change = s.clauses().get(0);
        assertThat(change.action()).isEqualTo("change-seats");
        assertThat(change.effect()).isEqualTo(Clause.Effect.CHANGE);
        assertThat(change.targets()).containsExactly(AI202);
        assertThat(change.direction()).isEqualTo(down);
        assertThat(change.quantity()).isEqualTo(two);
        assertThat(change.recipients()).isEmpty();
        assertThat(change.amount()).as("amounts aren't paired with a part until the reader reads parts").isNull();
        Clause send = s.clauses().get(1);
        assertThat(send.action()).isEqualTo("send-itinerary");
        assertThat(send.effect()).isEqualTo(Clause.Effect.SEND);
        assertThat(send.targets()).containsExactly(AI202);
        assertThat(send.recipients()).containsExactly(me);
        assertThat(send.direction()).isNull();
        assertThat(send.quantity()).isNull();
        assertThat(s.ceilings()).containsExactly(cap);
        // The views give exactly what the request said before parts existed.
        assertThat(s.mode()).isEqualTo(TaskMode.WRITE);
        assertThat(s.sendAsked()).isTrue();
        assertThat(s.direction()).isEqualTo(down);
        assertThat(s.quantity()).isEqualTo(two);
        assertThat(s.recipient()).isEqualTo(me);
        assertThat(s.targets()).containsExactly(AI202);
    }

    @Test
    @DisplayName("a send with no one named has no recipient; a part with no form in force at the door has no action")
    void sendToNoOne() {
        TaskSpec s = LegacyFormMapper.map(new LegacyFormMapper.Reading(TaskMode.READ, List.of(), null, null, true, null,
                Set.of(OfferCause.NOTHING_NAMED), List.of()), Map.of("read", "look-up"), MODEL);
        assertThat(s.clauses()).extracting(Clause::action).containsExactly("look-up", null);
        assertThat(s.clauses().get(1).recipients()).isEmpty();
        assertThat(s.recipient()).isNull();
        assertThat(s.sendAsked()).isTrue();
        assertThat(LegacyFormMapper.map(new LegacyFormMapper.Reading(TaskMode.READ, List.of(), null, null, false,
                null, Set.of(), List.of()), null, MODEL).clauses().get(0).action()).isNull();
    }

    @Test
    @DisplayName("why it is open is kept by name, each once, in one fixed order, so the same reading gives the same bytes")
    void offerCauses() {
        Set<OfferCause> inOrder = new LinkedHashSet<>(List.of(OfferCause.COMPARISON, OfferCause.UNNAMED,
                OfferCause.DROPPED));
        TaskSpec s = map(TaskMode.READ, List.of(AI202), null, null, false, null, inOrder, List.of());
        assertThat(s.offer()).containsExactly(OfferCause.UNNAMED, OfferCause.DROPPED, OfferCause.COMPARISON);
        assertThat(s.mayOffer()).isTrue();
        assertThat(LegacyFormMapper.causes(EnumSet.allOf(OfferCause.class))).containsExactly(OfferCause.values());
        assertThat(LegacyFormMapper.causes(null)).isEmpty();
    }

    @Test
    @DisplayName("a request that couldn't be read has no parts at all and says it wasn't read")
    void notRead() {
        CaptureInfo fallback = new CaptureInfo(CaptureMethod.FALLBACK, "unsure", "m", "h", "p", "v");
        TaskSpec s = LegacyFormMapper.notRead(fallback);
        assertThat(s.clauses()).isEmpty();
        assertThat(s.offer()).containsExactly(OfferCause.NOT_READ);
        assertThat(s.mode()).isEqualTo(TaskMode.READ);
        assertThat(s.sendAsked()).isFalse();
        assertThat(s.targets()).isEmpty();
        assertThat(s.mayOffer()).isTrue();
        assertThat(s.capture()).isEqualTo(fallback);
    }
}
