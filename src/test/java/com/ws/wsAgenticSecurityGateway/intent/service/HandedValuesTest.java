package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.intent.kind.DoorKinds;
import com.ws.wsAgenticSecurityGateway.intent.kind.TestKinds;
import com.ws.wsAgenticSecurityGateway.intent.model.CaptureInfo;
import com.ws.wsAgenticSecurityGateway.intent.model.CaptureMethod;
import com.ws.wsAgenticSecurityGateway.intent.model.EarlierValue;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskMode;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSpec;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskTarget;
import com.ws.wsAgenticSecurityGateway.intent.support.TaskFixtures;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/** Build order step 90: the request's values work handed on may carry, and which of them a message names. */
class HandedValuesTest {

    private static final DoorKinds KINDS = TestKinds.finance();
    private static final String ME = "person@example.com";

    private static TaskSpec spec(String... tickers) {
        List<TaskTarget> targets = new ArrayList<>();
        for (String t : tickers) {
            targets.add(new TaskTarget(t, 0, t.length(), TaskTarget.Provenance.LITERAL));
        }
        return TaskFixtures.spec(TaskMode.WRITE, false, targets, null, null, false, null,
                new CaptureInfo(CaptureMethod.MODEL, null, "m", "h", "p", "v"));
    }

    private static List<HandedValues.Value> of(TaskSpec spec, String recipient) {
        return HandedValues.of(spec, KINDS, recipient, ME);
    }

    @Test
    @DisplayName("the list: what the request is about, then values from earlier messages, then who it sends to, each "
            + "once; the person's own address is never in it")
    void list() {
        TaskSpec s = spec("AAPL", "msft", "AAPL").withEarlier(List.of(new EarlierValue("TSLA", "r1", 1_766_300_000L),
                new EarlierValue("MSFT", "r2", 1_766_300_000L)));
        List<HandedValues.Value> values = of(s, "Bob@Example.com");
        assertThat(values).extracting(HandedValues.Value::key).containsExactly("t:AAPL", "t:MSFT", "t:TSLA",
                "r:bob@example.com");
        assertThat(values.get(0).forms()).as("the door's approved names, as it keeps them").contains("AAPL", "apple",
                "apple inc");
        assertThat(HandedValues.place(values, HandedValues.targetKey("MSFT"))).isEqualTo(1);
        assertThat(HandedValues.place(values, HandedValues.recipientKey(" BOB@example.com "))).isEqualTo(3);
        assertThat(HandedValues.place(values, HandedValues.targetKey("NVDA"))).isEqualTo(-1);
        assertThat(of(s, ME)).as("a send to the person themself").extracting(HandedValues.Value::key)
                .doesNotContain("r:" + ME);
        assertThat(of(s, null)).hasSize(3);
        assertThat(values.get(0).toString()).isEqualTo("Value");
        assertThat(HandedValues.of(null, null, null, null)).isEmpty();
    }

    @Test
    @DisplayName("build order step 113: what earlier answers brought back goes with the values, and who the earlier "
            + "sends went to comes last, each once and never the person")
    void earlierOnes() {
        TaskSpec s = spec("AAPL").withEarlier(List.of(new EarlierValue("TSLA", "r1", 1_766_300_000L),
                new EarlierValue("NVDA", "r1", 1_766_300_000L, null, "TSLA"),
                new EarlierValue("ann@example.com", "r2", 1_766_300_000L, EarlierValue.RECIPIENT, null),
                new EarlierValue("Bob@example.com", "r2", 1_766_300_000L, EarlierValue.RECIPIENT, null),
                new EarlierValue(ME, "r2", 1_766_300_000L, EarlierValue.RECIPIENT, null)));
        assertThat(of(s, null)).extracting(HandedValues.Value::key).containsExactly("t:AAPL", "t:TSLA", "t:NVDA",
                "r:ann@example.com", "r:bob@example.com");
        assertThat(of(s, "bob@example.com")).extracting(HandedValues.Value::key).containsExactly("t:AAPL", "t:TSLA",
                "t:NVDA", "r:bob@example.com", "r:ann@example.com");
        assertThat(HandedValues.named(Map.of("input", "send it to ann@example.com"), of(s, null)))
                .containsExactly(3);
    }

    @Test
    @DisplayName("the list holds at most 64 values, worked out the same on both sides of a handover")
    void capped() {
        String[] many = new String[70];
        for (int i = 0; i < many.length; i++) {
            many[i] = "T" + (char) ('A' + i / 26) + (char) ('A' + i % 26);
        }
        List<HandedValues.Value> values = of(spec(many), "bob@example.com");
        assertThat(values).hasSize(64);
        assertThat(values).isEqualTo(of(spec(many), "bob@example.com"));
        assertThat(values).extracting(HandedValues.Value::key).doesNotContain("r:bob@example.com");
    }

    @Test
    @DisplayName("a message names a value as a whole word, as written, as the door shows it, or by an approved name, "
            + "anywhere in its inputs")
    void named() {
        List<HandedValues.Value> values = of(spec("AAPL", "MSFT", "TSLA"), "bob@example.com");
        assertThat(HandedValues.named(Map.of("input", "price of aapl today"), values)).containsExactly(0);
        assertThat(HandedValues.named(Map.of("input", "how is APPLE INC doing?"), values)).containsExactly(0);
        assertThat(HandedValues.named(Map.of("a", List.of("x", Map.of("b", "MSFT."))), values)).containsExactly(1);
        assertThat(HandedValues.named(Map.of("to", "bob@example.com", "n", 5), values)).containsExactly(3);
        assertThat(HandedValues.named(Map.of("input", "AAPLX and XMSFT and TSLA_1 and bob@example.com.au"), values))
                .as("only whole words").isEmpty();
        assertThat(HandedValues.named(Map.of("input", "MSFT-AAPL, TSLA"), values))
                .as("values joined into one word name neither").containsExactly(2);
        assertThat(HandedValues.named(Map.of("input", "MSFT. AAPL - TSLA"), values)).containsExactly(0, 1, 2);
        assertThat(HandedValues.named(Map.of("input", "nothing of the request"), values)).isEmpty();
        assertThat(HandedValues.named(Map.of(), values)).isEmpty();
        assertThat(HandedValues.named(null, values)).isEmpty();
        assertThat(HandedValues.named(Map.of("input", "AAPL"), List.of())).isEmpty();
    }

    @Test
    @DisplayName("inputs too large or too deep to read for sure name nothing for sure")
    void unreadable() {
        List<HandedValues.Value> values = of(spec("AAPL"), null);
        assertThat(HandedValues.named(Map.of("input", "AAPL " + "x".repeat(HandedValues.MOST_CHARS)), values))
                .isNull();
        Object deep = "AAPL";
        for (int i = 0; i <= HandedValues.MOST_DEPTH; i++) {
            deep = List.of(deep);
        }
        Map<String, Object> args = new HashMap<>();
        args.put("input", deep);
        assertThat(HandedValues.named(args, values)).isNull();
    }
}
