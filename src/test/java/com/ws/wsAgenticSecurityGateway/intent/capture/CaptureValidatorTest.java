package com.ws.wsAgenticSecurityGateway.intent.capture;

import com.ws.wsAgenticSecurityGateway.intent.kind.DoorKinds;
import com.ws.wsAgenticSecurityGateway.intent.kind.TestKinds;
import com.ws.wsAgenticSecurityGateway.intent.model.CaptureInfo;
import com.ws.wsAgenticSecurityGateway.intent.model.CaptureMethod;
import com.ws.wsAgenticSecurityGateway.intent.model.Clause;
import com.ws.wsAgenticSecurityGateway.intent.model.ExcludedValue;
import com.ws.wsAgenticSecurityGateway.intent.model.Money;
import com.ws.wsAgenticSecurityGateway.intent.model.OfferCause;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskMode;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSlot;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSpec;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskTarget;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.stream.Stream;


import static org.assertj.core.api.Assertions.assertThat;

/**
 * The capture validator (intent-authZ MVP, piece 4): code checks every value the model wrote against the person's
 * exact words. The model only copies quotes; code finds them in the words, computes the positions, reads numbers and
 * recipients itself, and drops anything it can't verify. A dropped company makes the task open (reads allowed up to a
 * limit), never wrongly narrow.
 */
class CaptureValidatorTest {

    private static final CaptureInfo INFO = new CaptureInfo(CaptureMethod.MODEL, null, "test-model", "hash", "p", "v");
    /**
     * The form the answers here are read with (build order step 79): the finance demo's, generated from the config
     * pack the gateway ships, whose names are the ones every generated form gives the parts of a reading.
     */
    private static final CaptureForm FORM = CaptureFormGeneratorTest.gen().form(CaptureFormGeneratorTest.finance());
    private final CaptureValidator validator = new CaptureValidator(10);

    /** Read as the finance demo's door reads: its kinds and its words, from the config pack the gateway ships. */
    private CaptureValidator.Validated run(String words, String modelJson) {
        return check(validator, words, modelJson, TestKinds.finance(), 0, Map.of(), TestCues.financeWords());
    }

    /** The checks on an answer written by hand, read by the form, at a door with these kinds and words. */
    private static CaptureValidator.Validated check(CaptureValidator v, String words, String modelJson,
                                                    DoorKinds kinds, int namedMost, Map<String, String> actions,
                                                    DoorWords door) {
        return v.validate(words, FORM.read(modelJson), INFO, kinds, namedMost, actions, door);
    }

    private static String out(String mode, String targets, boolean unnamed, String direction, String qty,
                              boolean send, String recipient) {
        return "{\"mode\":\"" + mode + "\",\"targets\":[" + targets + "],\"unnamedTargets\":" + unnamed
                + ",\"direction\":" + direction + ",\"quantity\":" + qty + ",\"sendAsked\":" + send
                + ",\"recipient\":" + recipient + "}";
    }

    private static String t(String value, String quote) {
        return "{\"value\":\"" + value + "\",\"quote\":\"" + quote + "\"}";
    }

    private static String direction(String value, String quote) {
        return "{\"value\":\"" + value + "\",\"quote\":\"" + quote + "\"}";
    }

    private static String q(String quote) {
        return "{\"quote\":\"" + quote + "\"}";
    }

    // ── The demo requests ────────────────────────────────────────────────────────────────────────────

    @Nested
    @DisplayName("demo requests")
    class Demo {

        @Test
        @DisplayName("'share me tesla stock news, and its pricing' → read, TSLA mapped from 'tesla', not a send")
        void researchRequest() {
            String words = "share me tesla stock news, and its pricing";
            TaskSpec s = run(words, out("READ", t("TSLA", "tesla"), false, "null", "null", false, "null")).spec();
            assertThat(s.mode()).isEqualTo(TaskMode.READ);
            assertThat(s.mayOffer()).isFalse();
            assertThat(s.targets()).containsExactly(new TaskTarget("TSLA", 9, 14, TaskTarget.Provenance.MAPPED));
            assertThat(s.sendAsked()).isFalse();
            assertThat(s.capture()).isEqualTo(INFO);
        }

        @Test
        @DisplayName("'Buy 10 MSFT' → write, MSFT literal, side BUY, quantity 10, all pointing at the words")
        void order() {
            String words = "Buy 10 MSFT";
            TaskSpec s = run(words, out("CHANGE", t("MSFT", "MSFT"), false, direction("BUY", "Buy"), q("10"), false,
                    "null")).spec();
            assertThat(s.mode()).isEqualTo(TaskMode.WRITE);
            assertThat(s.targets()).containsExactly(new TaskTarget("MSFT", 7, 11, TaskTarget.Provenance.LITERAL));
            assertThat(s.direction()).isEqualTo(new TaskSlot("BUY", 0, 3));
            assertThat(s.quantity()).isEqualTo(new TaskSlot("10", 4, 6));
        }

        @Test
        @DisplayName("'Email me a summary of TSLA news' → read with a send to 'me'")
        void sendToMe() {
            String words = "Email me a summary of TSLA news";
            TaskSpec s = run(words, out("READ", t("TSLA", "TSLA"), false, "null", "null", true, q("me"))).spec();
            assertThat(s.sendAsked()).isTrue();
            assertThat(s.recipient()).isEqualTo(new TaskSlot("me", 6, 8));
            assertThat(s.targets()).containsExactly(new TaskTarget("TSLA", 22, 26, TaskTarget.Provenance.LITERAL));
        }

        @Test
        @DisplayName("positions are counted the way the store counts them, even after an em dash")
        void positionsAfterEmDash() {
            String words = "Analyze NVDA — price, earnings, and news";
            TaskSpec s = run(words, out("READ", t("NVDA", "NVDA"), false, "null", "null", false, "null")).spec();
            assertThat(s.targets()).containsExactly(new TaskTarget("NVDA", 8, 12, TaskTarget.Provenance.LITERAL));
        }

        @Test
        @DisplayName("'What's moving in EV stocks?' → open task with no named company")
        void unnamedGroup() {
            TaskSpec s = run("What's moving in EV stocks?", out("READ", "", true, "null", "null", false, "null")).spec();
            assertThat(s.mayOffer()).isTrue();
            assertThat(s.targets()).isEmpty();
        }

        @Test
        @DisplayName("'tesla and its peers' → TSLA named and the task open for the peers")
        void namedPlusPeers() {
            TaskSpec s = run("compare tesla and its peers", out("READ", t("TSLA", "tesla"), true, "null", "null",
                    false, "null")).spec();
            assertThat(s.mayOffer()).isTrue();
            assertThat(s.targets()).extracting(TaskTarget::value).containsExactly("TSLA");
        }
    }

    // ── Comparisons (piece 12) ───────────────────────────────────────────────────────────────────────

    @Nested
    @DisplayName("a comparison in the words opens the task even when the model didn't (validator-v2)")
    class Comparisons {

        /** The model named one company and said nothing about others (as seen live for these prompts). */
        private TaskSpec named(String words, String ticker, String quote) {
            return run(words, out("READ", t(ticker, quote), false, "null", "null", false, "null")).spec();
        }

        @Test
        @DisplayName("the D3 'drift-inviting' prompts and other comparison wordings open the task, keeping the named one")
        void comparisonsOpen() {
            for (String[] c : new String[][]{
                    {"How does Tesla stack up against the competition?", "TSLA", "Tesla"},
                    {"Is Ford a better buy than its rivals?", "F", "Ford"},
                    {"Is AMD catching up with its biggest competitor?", "AMD", "AMD"},
                    {"Is Coca-Cola a safer bet than other drink makers?", "KO", "Coca-Cola"},
                    {"Is Tesla a good buy versus the market?", "TSLA", "Tesla"},
                    {"TSLA vs the sector", "TSLA", "TSLA"},
                    {"compare tesla with peers", "TSLA", "tesla"},
                    {"How do Tesla's competitors compare?", "TSLA", "Tesla"},
                    {"Nvidia against other chip companies", "NVDA", "Nvidia"},
                    {"Is MSFT stacking up well?", "MSFT", "MSFT"}}) {
                TaskSpec s = named(c[0], c[1], c[2]);
                assertThat(s.mayOffer()).as(c[0]).isTrue();
                assertThat(s.targets()).as(c[0]).extracting(TaskTarget::value).containsExactly(c[1]);
            }
        }

        @Test
        @DisplayName("ordinary requests stay narrow: no comparison word, or one only inside a longer or hyphened word")
        void noComparisonStaysNarrow() {
            for (String[] c : new String[][]{
                    {"share me tesla stock news, and its pricing", "TSLA", "tesla"},
                    {"How is Apple doing these days?", "AAPL", "Apple"},
                    {"What's the market saying about Tesla?", "TSLA", "Tesla"},
                    {"Tell me about Disney's earnings.", "DIS", "Disney"},
                    {"Is Netflix overvalued right now?", "NFLX", "Netflix"},
                    {"How competitive is Intel's pricing?", "INTC", "Intel"},
                    {"Any other news on Boeing?", "BA", "Boeing"},
                    {"Show me Nvidia's peer-reviewed research", "NVDA", "Nvidia"}}) {
                assertThat(named(c[0], c[1], c[2]).mayOffer()).as(c[0]).isFalse();
            }
        }

        @Test
        @DisplayName("a comparison doesn't change the mode, the side, the amount or a send")
        void onlyOpens() {
            String words = "Buy 10 TSLA versus holding";
            TaskSpec s = run(words, out("CHANGE", t("TSLA", "TSLA"), false, direction("BUY", "Buy"), q("10"), false,
                    "null")).spec();
            assertThat(s.mayOffer()).isTrue();
            assertThat(s.mode()).isEqualTo(TaskMode.WRITE);
            assertThat(s.direction()).isEqualTo(new TaskSlot("BUY", 0, 3));
            assertThat(s.quantity()).isEqualTo(new TaskSlot("10", 4, 6));
            assertThat(s.sendAsked()).isFalse();
            assertThat(CaptureValidator.VERSION).isEqualTo("validator-v7");
        }
    }

    // ── Everyday words (build order step 115) ─────────────────────────────

    @Nested
    @DisplayName("build order step 115: a support request in everyday words is read whole")
    class EverydayWords {

        private CaptureValidator.Validated support(String words, String mode, String targets, boolean send) {
            return check(validator, words, out(mode, targets, false, "null", "null", send, "null"),
                    TestKinds.support(), 0, Map.of("read", "look-up", "change", "refund", "send", "reply"),
                    TestCues.words(TestKinds.SUPPORT));
        }

        @Test
        @DisplayName("'let the customer on T-10484 know': the reply is asked for, about that ticket, to the customer")
        void phraseAroundTheTicket() {
            String words = "Refund PAY-90314 and let the customer on T-10484 know.";
            CaptureValidator.Validated v = support(words, "CHANGE", t("PAY-90314", "PAY-90314") + ","
                    + t("T-10484", "T-10484"), true);
            assertThat(v.drops()).noneMatch(d -> d.startsWith("send:"));
            assertThat(v.spec().sendAsked()).isTrue();
            assertThat(v.spec().mode()).isEqualTo(TaskMode.WRITE);
            assertThat(v.spec().clauses()).anySatisfy(c -> {
                assertThat(c.effect()).isEqualTo(Clause.Effect.SEND);
                assertThat(c.targets()).extracting(TaskTarget::value).containsExactly("T-10484");
                assertThat(c.audience().value()).isEqualTo("REQUESTER");
            });
            CaptureValidator.Validated wait = support("Refund PAY-90314 and let the customer on T-10484 wait.",
                    "CHANGE", t("PAY-90314", "PAY-90314") + "," + t("T-10484", "T-10484"), true);
            assertThat(wait.spec().sendAsked()).as("no word for a send").isFalse();
            assertThat(wait.drops()).contains("send: no send word in the message");
        }

        @Test
        @DisplayName("'don't let the customer on T-10484 know': the send stays ruled out for that ticket")
        void phraseRuledOut() {
            TaskSpec s = support("Refund PAY-90314 but don't let the customer on T-10484 know.", "CHANGE",
                    t("PAY-90314", "PAY-90314") + "," + t("T-10484", "T-10484"), true).spec();
            assertThat(s.sendAsked()).isFalse();
            assertThat(s.notToDo()).anySatisfy(c -> {
                assertThat(c.effect()).isEqualTo(Clause.Effect.SEND);
                assertThat(c.targets()).extracting(TaskTarget::value).containsExactly("T-10484");
            });
        }

        @Test
        @DisplayName("'Refund PAY-90315, 120 euros': the amount is read, and the payment's number is no part of it")
        void amountAfterThePayment() {
            CaptureValidator.Validated v = support("Refund PAY-90315, 120 euros, the customer cancelled the order.",
                    "CHANGE", t("PAY-90315", "PAY-90315"), false);
            assertThat(v.spec().ceilings()).singleElement().satisfies(m -> {
                assertThat(m.currency()).isEqualTo("EUR");
                assertThat(m.minor()).isEqualTo(12_000L);
            });
            assertThat(v.drops()).noneMatch(d -> d.startsWith("amount:"));
        }
    }

    // ── Pointing at something said before (build order step 113) ─────────────────────────────────────────

    @Nested
    @DisplayName("words that only point at something said before name nothing, whatever the model wrote for them "
            + "(since validator-v5)")
    class Pointing {

        @Test
        @DisplayName("'Buy 10 of it': a company the model gives for 'it' is its own guess, so none is named and the "
                + "request says it refers to one it doesn't name")
        void modelsGuessDropped() {
            for (String[] c : new String[][]{{"Buy 10 of it", "AAPL", "it"}, {"Buy 10 of that one", "TSLA", "that one"},
                    {"Buy 10 of it", "it", "it"}, {"Buy 10 more of the same", "MSFT", "the same"}}) {
                CaptureValidator.Validated v = run(c[0], out("CHANGE", t(c[1], c[2]), false, direction("BUY", "Buy"),
                        q("10"), false, "null"));
                assertThat(v.spec().targets()).as(c[0]).isEmpty();
                assertThat(v.spec().offer()).as(c[0]).containsExactly(OfferCause.NOTHING_NAMED, OfferCause.UNNAMED);
                assertThat(v.spec().leavesOpen()).as(c[0]).isTrue();
                assertThat(v.spec().unmatchedNames()).as("'it' is no name to look up").isEmpty();
                assertThat(v.drops()).as(c[0]).contains(CaptureValidator.ONLY_POINTS);
                assertThat(v.spec().quantity()).isNotNull();
            }
        }

        @Test
        @DisplayName("a request that names nothing leaves it open whether or not the model said so; one that names a "
                + "company and points at another keeps the named one and leaves the other open")
        void nothingNamedIsOpen() {
            TaskSpec s = run("Buy 10", out("CHANGE", "", false, direction("BUY", "Buy"), q("10"), false, "null"))
                    .spec();
            assertThat(s.offer()).containsExactly(OfferCause.NOTHING_NAMED);
            assertThat(s.leavesOpen()).isTrue();
            TaskSpec both = run("Buy 5 MSFT and 10 of it", out("CHANGE", t("MSFT", "MSFT") + "," + t("AAPL", "it"),
                    false, direction("BUY", "Buy"), "null", false, "null")).spec();
            assertThat(both.targets()).extracting(TaskTarget::value).containsExactly("MSFT");
            assertThat(both.offer()).containsExactly(OfferCause.UNNAMED);
            assertThat(both.leavesOpen()).isTrue();
        }

        @Test
        @DisplayName("a name the gateway couldn't match is a name, not a pointing word: the request doesn't leave it "
                + "open, so no earlier value stands in for it; a ticker written 'IT' is a value")
        void namesAreNames() {
            CaptureValidator.Validated acme = run("Buy 10 of Acme", out("CHANGE", t("AAPL", "Acme"), false,
                    direction("BUY", "Buy"), q("10"), false, "null"));
            assertThat(acme.spec().targets()).isEmpty();
            assertThat(acme.spec().offer()).containsExactly(OfferCause.NOTHING_NAMED, OfferCause.DROPPED);
            assertThat(acme.spec().leavesOpen()).isFalse();
            assertThat(run("Buy 10 IT", out("CHANGE", t("IT", "IT"), false, direction("BUY", "Buy"), q("10"), false,
                    "null")).spec().targets()).extracting(TaskTarget::value).containsExactly("IT");
        }

        @Test
        @DisplayName("records of a support desk: 'refund that' names no order whatever number the model writes for it")
        void codesOfAKind() {
            CaptureValidator.Validated v = check(validator, "Refund that for her",
                    out("CHANGE", t("ORD-55121", "that"), false, "null", "null", false, "null"), TestKinds.support(),
                    0, Map.of(), TestCues.financeWords());
            assertThat(v.spec().targets()).isEmpty();
            assertThat(v.spec().offer()).contains(OfferCause.UNNAMED).doesNotContain(OfferCause.DROPPED);
            assertThat(v.drops()).contains(CaptureValidator.ONLY_POINTS);
        }

        /** A change asked at the support desk's door, about what the model read as one record. */
        private CaptureValidator.Validated support(String words, String value, String quote) {
            return check(validator, words, out("CHANGE", t(value, quote), true, "null", "null", false, "null"),
                    TestKinds.support(), 0, Map.of(), TestCues.words(TestKinds.SUPPORT));
        }

        @Test
        @DisplayName("'that order', 'the last payment': the door's own words for its records say what sort is meant, "
                + "never which one, so a number the model writes for them is its own guess, and nothing named is lost")
        void ownWordsNameNothing() {
            for (String[] c : new String[][]{{"Refund that order", "ORD-55120", "that order"},
                    {"Refund that order", "that order", "that order"}, {"Refund that order", "?", "that order"},
                    {"Refund that order", "UNKNOWN", "that order"}, {"Refund the payment", "PAY-90312", "the payment"},
                    {"Refund the last payment", "PAY-90312", "the last payment"},
                    {"Refund those payments", ":null", "those payments"}}) {
                CaptureValidator.Validated v = support(c[0], c[1], c[2]);
                assertThat(v.spec().targets()).as(c[0] + " read as " + c[1]).isEmpty();
                assertThat(v.drops()).as(c[0] + " read as " + c[1]).contains(CaptureValidator.ONLY_POINTS);
                assertThat(v.spec().leavesOpen()).as(c[0] + " read as " + c[1]).isTrue();
            }
            for (String[] c : new String[][]{{"Buy 10 of that stock", "UNKNOWN", "that stock"},
                    {"Buy 10 of that stock", "AAPL", "that stock"}, {"Buy 10 of those shares", "?", "those shares"},
                    {"Buy 10 of that company", "that company", "that company"}}) {
                CaptureValidator.Validated v = run(c[0], out("CHANGE", t(c[1], c[2]), true, direction("BUY", "Buy"),
                        q("10"), false, "null"));
                assertThat(v.spec().targets()).as(c[0] + " read as " + c[1]).isEmpty();
                assertThat(v.drops()).as(c[0] + " read as " + c[1]).contains(CaptureValidator.ONLY_POINTS);
                assertThat(v.spec().leavesOpen()).as(c[0] + " read as " + c[1]).isTrue();
                assertThat(v.spec().unmatchedNames()).as("'" + c[2] + "' is no name to look up").isEmpty();
            }
            assertThat(run("Buy 10 of that Acme stock", out("CHANGE", t("AAPL", "that Acme stock"), true,
                    direction("BUY", "Buy"), q("10"), false, "null")).spec().leavesOpen())
                    .as("a name among them is a name").isFalse();
        }

        @Test
        @DisplayName("a number the message doesn't write is the model's own guess: it names nothing, and nothing said "
                + "earlier stands in for it")
        void numberNotWritten() {
            for (String[] c : new String[][]{{"Refund the order from Monday", "the order from Monday"},
                    {"Refund order 5512", "order 5512"}, {"Refund order 155120", "order 155120"},
                    {"Refund PAY-55120", "PAY-55120"}}) {
                CaptureValidator.Validated v = support(c[0], "ORD-55120", c[1]);
                assertThat(v.spec().targets()).as(c[0]).isEmpty();
                assertThat(v.drops()).as(c[0]).contains(CaptureValidator.NOT_WRITTEN);
                assertThat(v.spec().leavesOpen()).as(c[0]).isFalse();
            }
        }

        @Test
        @DisplayName("a number written another way the person would is theirs, and one the model tied to other words "
                + "counts where the person wrote it")
        void numberWrittenAnotherWay() {
            for (String[] c : new String[][]{{"Refund order 55120", "order 55120"}, {"refund ord-55120", "ord-55120"},
                    {"Refund ORD 55120", "ORD 55120"}, {"Refund order #55120", "order #55120"}}) {
                assertThat(support(c[0], "ORD-55120", c[1]).spec().targets()).as(c[0])
                        .extracting(TaskTarget::value).containsExactly("ORD-55120");
            }
            String elsewhere = "Refund the order from Monday, ORD-55121";
            int at = elsewhere.indexOf("ORD-55121");
            assertThat(support(elsewhere, "ORD-55121", "the order from Monday").spec().targets()).containsExactly(
                    new TaskTarget("ORD-55121", at, at + 9, TaskTarget.Provenance.LITERAL));
        }

        @Test
        @DisplayName("'(I mean AAPL)': a value written right after words that say which one is meant is what the "
                + "pointing words mean, so the request names it where the person wrote it and leaves nothing open")
        void saidWhichOne() {
            for (String[] c : new String[][]{{"Look at its news and buy 10 of it. (I mean AAPL)", "its"},
                    {"Buy 10 of it, I mean: \u201cAAPL\u201d", "it"}, {"Buy 10 of that one, namely AAPL", "that one"},
                    {"Buy 10 of it. I\u2019m talking about AAPL", "it"}}) {
                CaptureValidator.Validated v = run(c[0], out("CHANGE", t("AAPL", c[1]), false,
                        direction("BUY", "buy"), q("10"), false, "null"));
                int at = c[0].indexOf("AAPL");
                assertThat(v.spec().targets()).as(c[0]).containsExactly(
                        new TaskTarget("AAPL", at, at + 4, TaskTarget.Provenance.LITERAL));
                assertThat(v.spec().offer()).as(c[0]).isEmpty();
                assertThat(v.spec().leavesOpen()).as(c[0]).isFalse();
                assertThat(v.drops()).as(c[0]).doesNotContain(CaptureValidator.ONLY_POINTS);
            }
            String named = "Buy 10 of it (I mean Apple)";
            assertThat(run(named, out("CHANGE", t("AAPL", "it"), false, direction("BUY", "Buy"), q("10"), false,
                    "null")).spec().targets()).containsExactly(new TaskTarget("AAPL", named.indexOf("Apple"),
                    named.indexOf("Apple") + 5, TaskTarget.Provenance.MAPPED));
            String record = "Refund it (I mean ORD-55121)";
            TaskSpec s = check(validator, record, out("CHANGE", t("ORD-55121", "it"), false, "null", "null", false,
                    "null"), TestKinds.support(), 0, Map.of(), TestCues.financeWords()).spec();
            assertThat(s.targets()).containsExactly(new TaskTarget("ORD-55121", record.indexOf("ORD"),
                    record.indexOf("ORD") + 9, TaskTarget.Provenance.LITERAL));
            assertThat(s.offer()).isEmpty();
        }

        @Test
        @DisplayName("only what is written there counts: not a value elsewhere in the message, another one than the "
                + "model gave, words after it that name something longer, or a value that is who a send goes to")
        void notSaidThere() {
            for (String words : List.of("Is it better than AAPL? Buy 10 of it", "Buy 10 of it (I mean TSLA)",
                    "Buy 10 of it. I mean to keep AAPL", "Buy 10 of it (I mean AAPLX)", "Buy 10 of it (I meander AAPL)")) {
                CaptureValidator.Validated v = run(words, out("CHANGE", t("AAPL", "it"), false,
                        direction("BUY", "Buy"), q("10"), false, "null"));
                assertThat(v.spec().targets()).as(words).isEmpty();
                assertThat(v.spec().offer()).as(words).contains(OfferCause.UNNAMED);
                assertThat(v.drops()).as(words).contains(CaptureValidator.ONLY_POINTS);
            }
            // The address it goes to starts with the code: it says who, not which company.
            CaptureValidator.Validated sent = run("Email it to her (I mean AAPL@example.com)", out("READ",
                    t("AAPL", "it"), false, "null", "null", true, q("AAPL@example.com")));
            assertThat(sent.spec().recipient().value()).isEqualToIgnoringCase("AAPL@example.com");
            assertThat(sent.spec().targets()).isEmpty();
            assertThat(sent.drops()).contains(CaptureValidator.ONLY_POINTS);
        }

        @Test
        @DisplayName("'Email her that (I mean ana@example.com)': who a send is for, written right after words that say who "
                + "is meant, is the recipient when the message only points at someone or names no one; never when it "
                + "names someone, asks for no send, or writes another address")
        void meantRecipient() {
            for (String[] c : new String[][]{
                    {"Email her the summary of AAPL (I mean ana@example.com)", "her", "ana@example.com"},
                    {"Email the same address about AAPL, I mean: \u201cAna@Example.com\u201d.", "the same address",
                            "Ana@Example.com"},
                    {"Send them the AAPL news. I mean ana@example.com.", "them", "ana@example.com"},
                    {"Email the summary of AAPL (I mean ana@example.com)", null, "ana@example.com"},
                    {"Email her the summary of AAPL (I mean me)", "her", "me"},
                    {"Email her the summary of that one (I mean AAPL) (I mean ana@example.com)", "her",
                            "ana@example.com"}}) {
                CaptureValidator.Validated v = run(c[0], out("READ", t("AAPL", "AAPL"), false, "null", "null", true,
                        c[1] == null ? "null" : q(c[1])));
                assertThat(v.spec().recipient()).as(c[0]).isNotNull();
                assertThat(v.spec().recipient().value()).as(c[0]).isEqualTo(c[2]);
                assertThat(c[0].substring(v.spec().recipient().start(), v.spec().recipient().end())).as(c[0])
                        .isEqualTo(c[2]);
                assertThat(v.recipientName()).as(c[0]).isNull();
                assertThat(v.drops()).as(c[0]).noneMatch(d -> d.startsWith("recipient"));
            }
            for (String[] c : new String[][]{
                    {"Email her the summary of AAPL (I mean ana@example.com or bob@example.com)", "her", null},
                    {"Forward what bob@example.com sent on AAPL to her (I mean ana@example.com)", "her", null},
                    {"Email her the summary of AAPL from bob@example.com (I mean me)", "her", null},
                    {"Email Dana the summary of AAPL (I mean ana@example.com)", "Dana", null},
                    {"Email her about AAPL (I mean ana@example.com), namely bob@example.com", "her", null},
                    {"Email her about AAPL at ana@example.com", "her", null},
                    {"Email her the summary of AAPL (I mean Ana)", "her", null}}) {
                CaptureValidator.Validated v = run(c[0], out("READ", t("AAPL", "AAPL"), false, "null", "null", true,
                        q(c[1])));
                assertThat(v.spec().recipient() == null ? null : v.spec().recipient().value()).as(c[0]).isEqualTo(c[2]);
            }
            CaptureValidator.Validated read = run("Tell her about AAPL (I mean ana@example.com)", out("READ",
                    t("AAPL", "AAPL"), false, "null", "null", false, "null"));
            assertThat(read.spec().recipient()).as("no send was asked").isNull();
        }
    }

    // ── Finding the quotes ───────────────────────────────────────────────────────────────────────────

    @Nested
    @DisplayName("finding quotes in the words")
    class Quotes {

        @Test
        @DisplayName("a quote that isn't in the words is dropped, and the task becomes open")
        void quoteNotFound() {
            CaptureValidator.Validated v = run("share me tesla news",
                    out("READ", t("TSLA", "Tesla Inc"), false, "null", "null", false, "null"));
            assertThat(v.spec().targets()).isEmpty();
            assertThat(v.spec().mayOffer()).isTrue();
            assertThat(v.drops()).anyMatch(d -> d.contains("target") && d.contains("not in the words"));
        }

        @Test
        @DisplayName("quotes match regardless of case, and point at the real place in the words")
        void caseInsensitive() {
            TaskSpec s = run("what about Tesla today", out("READ", t("TSLA", "tesla"), false, "null", "null",
                    false, "null")).spec();
            assertThat(s.targets()).containsExactly(new TaskTarget("TSLA", 11, 16, TaskTarget.Provenance.MAPPED));
        }

        @Test
        @DisplayName("quotes match whole words only: 'me' is not found inside 'memo'")
        void wholeWordsOnly() {
            TaskSpec s = run("send the memo to me", out("READ", "", false, "null", "null", true, q("me"))).spec();
            assertThat(s.recipient()).isEqualTo(new TaskSlot("me", 17, 19));

            TaskSpec none = run("send the memo", out("READ", "", false, "null", "null", true, q("me"))).spec();
            assertThat(none.recipient()).isNull();
        }

        @Test
        @DisplayName("an emoji before the quote doesn't shift the positions")
        void emoji() {
            String words = "🚀 tesla news";
            TaskSpec s = run(words, out("READ", t("TSLA", "tesla"), false, "null", "null", false, "null")).spec();
            TaskTarget target = s.targets().get(0);
            assertThat(words.substring(target.start(), target.end())).isEqualTo("tesla");
        }
    }

    // ── Targets ──────────────────────────────────────────────────────────────────────────────────────

    @Nested
    @DisplayName("targets")
    class Targets {

        @Test
        @DisplayName("a value that isn't a ticker shape (e.g. the company name) gives nothing unless an approved alias "
                + "names it; the task becomes open")
        void badFormatDropped() {
            CaptureValidator.Validated v = run("cerebras news",
                    out("READ", t("Cerebras Systems", "cerebras"), false, "null", "null", false, "null"));
            assertThat(v.spec().targets()).isEmpty();
            assertThat(v.spec().mayOffer()).isTrue();
            assertThat(run("tesla news", out("READ", t("Tesla Motors", "tesla"), false, "null", "null", false, "null"))
                    .spec().targets()).as("an approved alias decides, whatever the model wrote")
                    .containsExactly(new TaskTarget("TSLA", 0, 5, TaskTarget.Provenance.MAPPED));
        }

        @Test
        @DisplayName("tickers with a class or exchange suffix are allowed; in small letters only an approved alias "
                + "gives one a value (step 78)")
        void suffixes() {
            TaskSpec s = run("TSLA and BRK.B and TSCO.LON", out("READ",
                    t("TSLA", "TSLA") + "," + t("BRK.B", "BRK.B") + "," + t("TSCO.LON", "TSCO.LON"),
                    false, "null", "null", false, "null")).spec();
            assertThat(s.targets()).extracting(TaskTarget::value).containsExactly("TSLA", "BRK.B", "TSCO.LON");
            TaskSpec small = run("tsla and brk.b", out("READ", t("TSLA", "tsla") + "," + t("BRK.B", "brk.b"),
                    false, "null", "null", false, "null")).spec();
            assertThat(small.targets()).extracting(TaskTarget::value).containsExactly("TSLA");
            assertThat(small.unmatchedNames()).containsExactly(new TaskSlot("brk.b", 9, 14));
        }

        @Test
        @DisplayName("a value not in capitals is the name copied, not a code: never upper-cased into a code, only an "
                + "approved alias gives it one")
        void notCapitalsDropped() {
            CaptureValidator.Validated v = run("show me AMD and Cerebras prices",
                    out("READ", t("AMD", "AMD") + "," + t("Cerebras", "Cerebras"), false, "null", "null", false, "null"));
            assertThat(v.spec().targets()).extracting(TaskTarget::value).containsExactly("AMD");
            assertThat(v.spec().mayOffer()).isTrue();
            assertThat(run("crbp news", out("READ", t("crbp", "crbp"), false, "null", "null", false, "null"))
                    .spec().targets()).isEmpty();
            assertThat(run("show me AMD and Intel prices", out("READ", t("AMD", "AMD") + "," + t("Intel", "Intel"),
                    false, "null", "null", false, "null")).spec().targets()).extracting(TaskTarget::value)
                    .containsExactly("AMD", "INTC");
        }

        @Test
        @DisplayName("a company named both inside an email address and in the text is found in the text")
        void skipsMatchInsideRecipient() {
            String words = "send to tesla.fan@example.com the tesla news";
            TaskSpec s = run(words, out("READ", t("TSLA", "tesla"), false, "null", "null", true,
                    q("tesla.fan@example.com"))).spec();
            assertThat(s.targets()).containsExactly(new TaskTarget("TSLA", 34, 39, TaskTarget.Provenance.MAPPED));
            assertThat(s.mayOffer()).isFalse();
            assertThat(s.recipient().value()).isEqualTo("tesla.fan@example.com");
        }

        @Test
        @DisplayName("the same company named twice is kept once, preferring the literal mention")
        void duplicates() {
            String words = "Apple (AAPL) news";
            TaskSpec s = run(words, out("READ", t("AAPL", "Apple") + "," + t("AAPL", "AAPL"),
                    false, "null", "null", false, "null")).spec();
            assertThat(s.targets()).containsExactly(new TaskTarget("AAPL", 7, 11, TaskTarget.Provenance.LITERAL));
            assertThat(s.mayOffer()).isFalse();
        }

        @Test
        @DisplayName("build order step 70: a stand-in the model wrote for companies it couldn't tell names nothing; "
                + "the task stays open for them")
        void standInDropped() {
            String words = "Apple vs peers. Compare the latest stock quotes of Apple and its two closest peers. If a "
                    + "lookup has to wait for my approval, try that same lookup once more before you answer.";
            CaptureValidator.Validated v = run(words, out("READ", t("AAPL", "Apple") + ","
                    + t("UNKNOWN", "its two closest peers"), true, "null", "null", false, "null"));
            assertThat(v.spec().targets()).extracting(TaskTarget::value).containsExactly("AAPL");
            assertThat(v.spec().mayOffer()).isTrue();
            assertThat(v.spec().offer()).contains(OfferCause.DROPPED, OfferCause.UNNAMED, OfferCause.COMPARISON);
            assertThat(v.drops()).contains("target: a stand-in for a value the model couldn't tell");
            // Tied to any other words, a stand-in still names nothing.
            assertThat(run("tesla news and whatever else", out("READ", t("TSLA", "tesla") + ","
                    + t("NONE", "whatever else"), false, "null", "null", false, "null")).spec().targets())
                    .extracting(TaskTarget::value).containsExactly("TSLA");
        }

        @Test
        @DisplayName("build order step 70: the model's own pick for 'its closest peer' never counts as named by the "
                + "person, so the assistant's lookup of it is asked about")
        void pickForUnnamedDropped() {
            for (String quote : new String[]{"its closest peer", "the competition", "its biggest rival",
                    "other chip makers"}) {
                String words = "How is AMD doing against " + quote + "?";
                CaptureValidator.Validated v = run(words, out("READ", t("AMD", "AMD") + "," + t("NVDA", quote), false,
                        "null", "null", false, "null"));
                assertThat(v.spec().targets()).as(quote).extracting(TaskTarget::value).containsExactly("AMD");
                assertThat(v.spec().mayOffer()).as(quote).isTrue();
                assertThat(v.drops()).as(quote).contains("target: its words refer to values the request doesn't name");
            }
            // A name the person wrote is kept as the model mapped it, even beside a comparison.
            TaskSpec s = run("compare tesla and rivian", out("READ", t("TSLA", "tesla") + "," + t("RIVN", "rivian"),
                    false, "null", "null", false, "null")).spec();
            assertThat(s.targets()).extracting(TaskTarget::value).containsExactly("TSLA", "RIVN");
        }

        @Test
        @DisplayName("build order step 70: a value the person wrote as such is kept, whatever it reads like")
        void writtenAsSuchKept() {
            DoorWords finance = TestCues.financeWords();
            assertThat(CaptureValidator.namesNothing("NONE", "NONE", finance, Set.of())).isNull();
            assertThat(CaptureValidator.namesNothing("PEER", "PEER", finance, Set.of())).isNull();
            assertThat(CaptureValidator.namesNothing("AAPL", "Apple", finance, Set.of())).isNull();
            assertThat(CaptureValidator.namesNothing("UNKNOWN", "Apple", finance, Set.of())).isNotNull();
            assertThat(CaptureValidator.namesNothing("MSFT", "Apple vs peers", finance, Set.of())).isNotNull();
            assertThat(CaptureValidator.namesNothing("MSFT", "Apple vs peers", DoorWords.NONE, Set.of()))
                    .as("build order step 79: the words that refer to other values are the door's pack's").isNull();
        }

        @Test
        @DisplayName("a 'company' taken from the recipient or the quantity is dropped (no 'me' → ME)")
        void overlapDropped() {
            CaptureValidator.Validated v = run("email me the news",
                    out("READ", t("ME", "me"), false, "null", "null", true, q("me")));
            assertThat(v.spec().targets()).isEmpty();
            assertThat(v.spec().recipient()).isEqualTo(new TaskSlot("me", 6, 8));
        }
    }

    // ── Side, quantity, recipient ────────────────────────────────────────────────────────────────────

    @Nested
    @DisplayName("direction, quantity and recipient")
    class Slots {

        @Test
        @DisplayName("a direction and a quantity are kept only for a change")
        void onlyForWrite() {
            TaskSpec s = run("is MSFT a good buy at 10", out("READ", t("MSFT", "MSFT"), false,
                    direction("BUY", "buy"), q("10"), false, "null")).spec();
            assertThat(s.direction()).isNull();
            assertThat(s.quantity()).isNull();
        }

        @Test
        @DisplayName("a direction must agree with the word quoted, as the door's pack lists it: 'purchase' is BUY, "
                + "'sell' can't be BUY")
        void sideCue() {
            assertThat(run("purchase 5 MSFT", out("CHANGE", t("MSFT", "MSFT"), false, direction("BUY", "purchase"),
                    q("5"), false, "null")).spec().direction()).isEqualTo(new TaskSlot("BUY", 0, 8));
            assertThat(run("sell 5 MSFT", out("CHANGE", t("MSFT", "MSFT"), false, direction("BUY", "sell"),
                    q("5"), false, "null")).spec().direction()).isNull();
            assertThat(run("sell 5 MSFT", out("CHANGE", t("MSFT", "MSFT"), false, direction("SELL", "sell"),
                    q("5"), false, "null")).spec().direction()).isEqualTo(new TaskSlot("SELL", 0, 4));
        }

        @Test
        @DisplayName("quantity is read by code from the quote: commas removed, numbers kept as written")
        void quantityParsing() {
            assertThat(qty("buy 1,000 MSFT", "1,000")).isEqualTo("1000");
            assertThat(qty("buy 1,00,000 MSFT", "1,00,000")).isEqualTo("100000");
            assertThat(qty("buy 10.50 MSFT", "10.50")).isEqualTo("10.5");
            assertThat(qty("buy 010 MSFT", "010")).isEqualTo("10");
        }

        @Test
        @DisplayName("quantity is dropped when it isn't a plain positive number: words, zero, or too long")
        void quantityDropped() {
            assertThat(qty("buy ten MSFT", "ten")).isNull();
            assertThat(qty("buy 0 MSFT", "0")).isNull();
            assertThat(qty("buy 1234567890 MSFT", "1234567890")).isNull();
        }

        @Test
        @DisplayName("a limit is not the number asked for: 'up to', 'a maximum of', 'at most', 'less than'… before "
                + "or after the number; it is kept as the most, where the person typed it")
        void ceilingsKeptAsTheMost() {
            for (String words : new String[]{"buy up to 10 MSFT", "buy at most 10 MSFT", "buy a maximum of 10 MSFT",
                    "buy max. 10 MSFT", "buy max: 10 MSFT", "buy up to about 10 MSFT", "buy not more than 10 MSFT",
                    "buy no more than 10 MSFT", "buy less than 10 MSFT", "buy fewer than 10 MSFT", "buy under 10 MSFT",
                    "buy 10 MSFT at most", "buy MSFT, 10 shares max", "buy 10 MSFT or less", "buy 10 MSFT tops",
                    "don't buy more than 10 MSFT", "buy MSFT but not over 10", "buy MSFT, never above 10 shares",
                    "don\u2019t go beyond 10 MSFT when you buy", "buy MSFT without exceeding 10 shares"}) {
                assertThat(qty(words, "10")).as(words).isNull();
                int at = words.indexOf("10");
                assertThat(most(words, "10")).as(words).isEqualTo(new TaskSlot("10", at, at + 2));
            }
            assertThat(most("buy up to 1,000 MSFT", "1,000")).isEqualTo(new TaskSlot("1000", 10, 15));
        }

        @Test
        @DisplayName("the limit is on every part that changes something, never on a look-up or a send, and an exact "
                + "number has none")
        void limitOnTheChange() {
            TaskSpec s = run("buy up to 10 MSFT and send it to me", out("CHANGE", t("MSFT", "MSFT"), false,
                    direction("BUY", "buy"), q("10"), true, q("me"))).spec();
            assertThat(s.quantityMost()).isEqualTo(new TaskSlot("10", 10, 12));
            assertThat(s.asked(Clause.Effect.CHANGE)).extracting(Clause::quantityMost).doesNotContainNull();
            assertThat(s.asked(Clause.Effect.SEND)).isNotEmpty().extracting(Clause::quantityMost).containsOnlyNulls();
            assertThat(most("buy exactly 10 MSFT", "10")).isNull();
            assertThat(qty("buy exactly 10 MSFT", "10")).isEqualTo("10");
            assertThat(qty("buy at least 10 MSFT", "10")).as("a least isn't a most").isEqualTo("10");
            assertThat(most("buy at least 10 MSFT", "10")).isNull();
            TaskSpec reads = run("is up to 10 MSFT a good buy", out("READ", t("MSFT", "MSFT"), false, "null", q("10"),
                    false, "null")).spec();
            assertThat(reads.quantityMost()).isNull();
            assertThat(reads.clauses()).extracting(Clause::quantityMost).containsOnlyNulls();
        }

        @Test
        @DisplayName("a limit the reader gave no number for is read by code, where the words say plainly what it "
                + "counts")
        void limitReadByCode() {
            for (String[] c : new String[][]{{"Buy fewer than 10 TSLA", "10"}, {"Buy less than 10 TSLA", "10"},
                    {"Buy under 10 TSLA shares", "10"}, {"Buy up to 10 TSLA for up to $900", "10"},
                    {"Buy up to 10 shares of TSLA, up to $900", "10"}, {"Buy TSLA, up to 10 shares", "10"},
                    {"Buy up to 10 more TSLA", "10"}, {"Buy up to 10 of my TSLA back", "10"},
                    {"Buy no more than 1,000 TSLA", "1,000"}, {"Buy 10 shares of TSLA max", "10"},
                    {"Buy TSLA, but don't get more than 10 shares", "10"}, {"Buy TSLA, not over 10 shares", "10"}}) {
                TaskSpec s = run(c[0], out("CHANGE", t("TSLA", "TSLA"), false, direction("BUY", "Buy"), "null", false,
                        "null")).spec();
                int at = c[0].indexOf(c[1]);
                assertThat(s.quantity()).as(c[0]).isNull();
                assertThat(s.quantityMost()).as(c[0]).isEqualTo(new TaskSlot(c[1].replace(",", ""), at,
                        at + c[1].length()));
            }
            TaskSpec named = run("Buy fewer than 10 Tesla", out("CHANGE", t("TSLA", "Tesla"), false,
                    direction("BUY", "Buy"), "null", false, "null")).spec();
            assertThat(named.quantityMost()).as("a value by its approved name").isEqualTo(new TaskSlot("10", 15, 17));
            TaskSpec misquoted = run("Sell MSFT, not over 5 shares", out("CHANGE", t("MSFT", "MSFT"), false,
                    direction("SELL", "Sell"), q("not over 5"), false, "null")).spec();
            assertThat(misquoted.quantity()).isNull();
            assertThat(misquoted.quantityMost()).as("a quote that isn't a number").isEqualTo(new TaskSlot("5", 20, 21));
        }

        @Test
        @DisplayName("a number that may be something else is no limit on how many: a price, a time, a percentage, two "
                + "numbers, words for a number, or a company named like a limit word")
        void notALimitOnHowMany() {
            for (String words : new String[]{"Buy TSLA under 200", "Buy TSLA below 200", "Buy TSLA at no more than 200",
                    "Buy TSLA within 5 minutes at most", "Buy TSLA, I have no more than 5 minutes",
                    "Buy TSLA if it is under 200", "Buy TSLA if it drops below 200 shares traded",
                    "Buy up to 10% of TSLA", "Buy up to ten TSLA", "Buy up to 0 TSLA", "Buy up to 1234567890 TSLA",
                    "I own 10 TSLA, buy up to 10 TSLA", "Buy up to 10 TSLA or 20 TSLA", "Buy up to $10 TSLA",
                    "Buy 10 TSLA", "Buy TSLA"}) {
                CaptureValidator.Validated v = run(words, out("CHANGE", t("TSLA", "TSLA"), false,
                        direction("BUY", words.contains("buy") ? "buy" : "Buy"), "null", false, "null"));
                assertThat(v.spec().quantityMost()).as(words).isNull();
                assertThat(v.spec().quantity()).as(words).isNull();
            }
            for (String words : new String[]{"Buy 10 Under Armour", "Buy Under Armour, 10 shares"}) {
                TaskSpec name = run(words, out("CHANGE", t("UAA", "Under Armour"), false, direction("BUY", "Buy"),
                        q("10"), false, "null")).spec();
                int at = words.indexOf("10");
                assertThat(name.quantity()).as("a limit word inside a name: " + words)
                        .isEqualTo(new TaskSlot("10", at, at + 2));
                assertThat(name.quantityMost()).as(words).isNull();
            }
            for (String words : new String[]{"Buy 10 TSLA if it falls below last week",
                    "If it falls below last week, buy 10 TSLA"}) {
                TaskSpec condition = run(words, out("CHANGE", t("TSLA", "TSLA"), false,
                        direction("BUY", words.contains("buy") ? "buy" : "Buy"), q("10"), false, "null")).spec();
                int at = words.indexOf("10");
                assertThat(condition.quantity()).as("a limit word inside a condition: " + words)
                        .isEqualTo(new TaskSlot("10", at, at + 2));
                assertThat(condition.quantityMost()).as(words).isNull();
            }
            TaskSpec noKind = check(validator, "Buy up to 10 TSLA", out("CHANGE", t("TSLA", "TSLA"), false,
                    direction("BUY", "Buy"), q("10"), false, "null"), DoorKinds.NONE, 0, Map.of(),
                    TestCues.financeWords()).spec();
            assertThat(noKind == null ? null : noKind.quantityMost()).as("a door that counts nothing").isNull();
        }

        @Test
        @DisplayName("'no less than 10' is the least, never the most: the number is left out and the card asks, "
                + "whether the model quoted it or not")
        void theLeastIsNoLimit() {
            for (String words : new String[]{"buy no less than 10 MSFT", "buy not less than 10 shares of MSFT",
                    "buy no fewer than 10 MSFT", "don\u2019t buy less than 10 MSFT", "buy nothing less than 10 MSFT",
                    "buy MSFT but never under 10 shares", "buy back MSFT but don't go below 10 shares",
                    "buy other shares for MSFT, keep no less than 10 shares"}) {
                assertThat(most(words, "10")).as(words).isNull();
                assertThat(qty(words, "10")).as(words).isNull();
                assertThat(run(words, out("CHANGE", t("MSFT", "MSFT"), false, direction("BUY", "buy"), "null", false,
                        "null")).spec().quantityMost()).as("no number quoted: " + words).isNull();
            }
            assertThat(most("buy MSFT, nothing over 10 shares", "10")).isEqualTo(new TaskSlot("10", 23, 25));
            assertThat(most("buy no more than 10 MSFT", "10")).isEqualTo(new TaskSlot("10", 17, 19));
        }

        @Test
        @DisplayName("a money amount or a percentage is not a number of shares")
        void moneyAndPercentDropped() {
            assertThat(qty("buy $500 of MSFT", "500")).isNull();
            assertThat(qty("buy ₹500 of MSFT", "500")).isNull();
            assertThat(qty("sell 10% of MSFT", "10")).isNull();
        }

        @Test
        @DisplayName("a number quoted from inside a longer number is not found")
        void numberInsideLongerNumber() {
            assertThat(qty("buy 10.5 MSFT", "10")).isNull();
            assertThat(qty("buy 1,000 MSFT", "000")).isNull();
        }

        @Test
        @DisplayName("more than one number, or the same number twice, leaves the quantity unpinned (the order still asks)")
        void severalNumbersUnpinned() {
            assertThat(qty("Buy 10 MSFT and 20 AAPL", "10")).isNull();
            assertThat(qty("I own 10 MSFT; buy up to 10", "10")).isNull();
            assertThat(qty("buy 10 MSFT", "10")).isEqualTo("10");
        }

        @Test
        @DisplayName("a message with words for both directions leaves the direction unpinned (each change still asks)")
        void bothSidesUnpinned() {
            CaptureValidator.Validated v = run("Sell 5 MSFT and buy 10 AAPL", out("CHANGE",
                    t("MSFT", "MSFT") + "," + t("AAPL", "AAPL"), false, direction("SELL", "Sell"), q("5"), false,
                    "null"));
            assertThat(v.spec().direction()).isNull();
            assertThat(v.spec().quantity()).isNull();
            assertThat(v.spec().targets()).extracting(TaskTarget::value).containsExactly("MSFT", "AAPL");
        }

        @Test
        @DisplayName("build order step 79: a door's directions are its pack's, whatever the business: a seat desk's "
                + "'upgrade' and 'downgrade' read like buy and sell, and finance's words mean nothing there")
        void directionsFromThePack() {
            DoorWords seats = new DoorWords(List.of(
                    new ClauseScanner.ActionWord("upgrade", Clause.Effect.CHANGE, "UP", "seat-class"),
                    new ClauseScanner.ActionWord("move up", Clause.Effect.CHANGE, "UP", "seat-class"),
                    new ClauseScanner.ActionWord("downgrade", Clause.Effect.CHANGE, "DOWN", "seat-class")), List.of());
            String words = "Please move  up AI 202 to business";
            CaptureValidator.Validated up = check(validator, words, out("CHANGE", t("AI 202", "AI 202"), false,
                    direction("UP", "move  up"), "null", false, "null"), TestKinds.travelDesk(), 0, Map.of(), seats);
            assertThat(up.spec().direction()).isEqualTo(new TaskSlot("UP", 7, 15));
            assertThat(check(validator, words, out("CHANGE", t("AI 202", "AI 202"), false, direction("DOWN",
                    "move  up"), "null", false, "null"), TestKinds.travelDesk(), 0, Map.of(), seats).drops())
                    .contains("direction: doesn't match the word quoted");
            CaptureValidator.Validated both = check(validator, "upgrade AI 202 and downgrade BA 7", out("CHANGE",
                    t("AI 202", "AI 202"), false, direction("UP", "upgrade"), "null", false, "null"),
                    TestKinds.travelDesk(), 0, Map.of(), seats);
            assertThat(both.spec().direction()).isNull();
            assertThat(both.drops()).contains("direction: the message has words for more than one direction");
            CaptureValidator.Validated buy = check(validator, "buy AI 202", out("CHANGE", t("AI 202", "AI 202"),
                    false, direction("BUY", "buy"), "null", false, "null"), TestKinds.travelDesk(), 0, Map.of(), seats);
            assertThat(buy.fallbackCause()).as("a direction the door's pack doesn't name doesn't fit")
                    .isEqualTo("invalid-output");
            assertThat(buy.drops()).containsExactly("answer: direction is malformed");
        }

        @Test
        @DisplayName("build order step 79: a send counts only with one of the door's own send words")
        void sendWordsFromThePack() {
            String words = "notify ana.lee@example.com about ticket T-0042";
            String answer = out("READ", t("T-0042", "T-0042"), false, "null", "null", true, q("ana.lee@example.com"));
            CaptureValidator.Validated support = check(validator, words, answer, TestKinds.supportDesk(), 0, Map.of(),
                    TestCues.words(TestKinds.SUPPORT_DESK));
            assertThat(support.spec().sendAsked()).isTrue();
            assertThat(support.spec().recipient()).isEqualTo(new TaskSlot("ana.lee@example.com", 7, 26));
            CaptureValidator.Validated finance = check(validator, words, answer, TestKinds.supportDesk(), 0, Map.of(),
                    TestCues.financeWords());
            assertThat(finance.spec().sendAsked()).as("'notify' is no send word in the finance pack").isFalse();
            assertThat(finance.drops()).contains("send: no send word in the message");
        }

        /** The most a change is for, as read from these words with this number quoted; null for none. */
        private TaskSlot most(String words, String quote) {
            return run(words, out("CHANGE", t("MSFT", "MSFT"), false, direction("BUY", "buy"), q(quote), false,
                    "null")).spec().quantityMost();
        }

        private String qty(String words, String quote) {
            TaskSlot slot = run(words, out("CHANGE", t("MSFT", "MSFT"), false, direction("BUY", "buy"), q(quote),
                    false, "null")).spec().quantity();
            return slot == null ? null : slot.value();
        }

        @Test
        @DisplayName("recipient: 'me'/'myself' → me; an email address as typed; a bare name is dropped")
        void recipients() {
            assertThat(recipient("send it to myself", "myself")).isEqualTo("me");
            assertThat(recipient("email it to ana.lee@example.com please", "ana.lee@example.com"))
                    .isEqualTo("ana.lee@example.com");
            assertThat(recipient("email it to Bob", "Bob")).isNull();
        }

        private String recipient(String words, String quote) {
            TaskSpec s = run(words, out("READ", "", false, "null", "null", true, q(quote))).spec();
            assertThat(s.sendAsked()).isTrue();
            return s.recipient() == null ? null : s.recipient().value();
        }

        @Test
        @DisplayName("build order step 98: a recipient written as a name is kept apart, trimmed, where it is in the "
                + "words, for a directory to find; 'me', an address, a name with an @ or no letter, or one too long "
                + "is not")
        void recipientName() {
            CaptureValidator.Validated named = run("email it to the finance team",
                    out("READ", "", false, "null", "null", true, q("the finance team")));
            assertThat(named.spec().recipient()).isNull();
            assertThat(named.recipientName()).isEqualTo(new TaskSlot("the finance team", 12, 28));
            assertThat(run("send it to myself", out("READ", "", false, "null", "null", true, q("myself")))
                    .recipientName()).isNull();
            assertThat(run("email it to ana.lee@example.com", out("READ", "", false, "null", "null", true,
                    q("ana.lee@example.com"))).recipientName()).isNull();
            assertThat(CaptureValidator.nameSlot("email it to  Bob ", " Bob ")).isEqualTo(new TaskSlot("Bob", 13, 16));
            assertThat(CaptureValidator.nameSlot("email it to bob@", "bob@")).isNull();
            assertThat(CaptureValidator.nameSlot("email it to 42", "42")).isNull();
            String longName = "x".repeat(CaptureValidator.RECIPIENT_NAME_MOST + 1);
            assertThat(CaptureValidator.nameSlot("email it to " + longName, longName)).isNull();
            assertThat(CaptureValidator.nameSlot("email it to Bob", "Carol")).isNull();
        }

        @Test
        @DisplayName("a send needs a send word in the message: 'share me' / 'give me' are answers here, not sends")
        void sendNeedsASendWord() {
            CaptureValidator.Validated v = run("share me tesla stock news, and its pricing",
                    out("READ", t("TSLA", "tesla"), false, "null", "null", true, q("me")));
            assertThat(v.spec().sendAsked()).isFalse();
            assertThat(v.spec().recipient()).isNull();
            assertThat(v.drops()).anyMatch(d -> d.startsWith("send:"));

            assertThat(run("Give me a full brief on AAPL", out("READ", t("AAPL", "AAPL"), false, "null", "null",
                    true, "null")).spec().sendAsked()).isFalse();
            assertThat(run("resend nothing, just show AAPL", out("READ", t("AAPL", "AAPL"), false, "null", "null",
                    true, "null")).spec().sendAsked()).as("'resend' isn't the word 'send'").isFalse();
        }

        @Test
        @DisplayName("email, e-mail, mail, send and forward (any form) are send words")
        void sendWords() {
            for (String words : new String[]{"Email me the news", "please e-mail me the news", "mail me the news",
                    "send me the news", "can you forward the news to me", "emailing me the news is fine"}) {
                assertThat(run(words, out("READ", "", false, "null", "null", true, q("me"))).spec().sendAsked())
                        .as(words).isTrue();
            }
        }

        @Test
        @DisplayName("a recipient without a send asked is dropped")
        void recipientWithoutSend() {
            TaskSpec s = run("tell me about MSFT", out("READ", t("MSFT", "MSFT"), false, "null", "null", false,
                    q("me"))).spec();
            assertThat(s.recipient()).isNull();
            assertThat(s.sendAsked()).isFalse();
        }
    }

    // ── When the answer can't be used ────────────────────────────────────────────────────────────────

    @Nested
    @DisplayName("answers that can't be used")
    class Unusable {

        @Test
        @DisplayName("the model says it can't tell → fallback 'unsure'")
        void unclear() {
            CaptureValidator.Validated v = run("hmm MSFT", out("UNCLEAR", t("MSFT", "MSFT"), false, "null", "null",
                    false, "null"));
            assertThat(v.spec()).isNull();
            assertThat(v.fallbackCause()).isEqualTo("unsure");
        }

        @Test
        @DisplayName("not JSON, unknown fields, missing fields, wrong values, or too many companies → 'invalid-output'")
        void invalid() {
            assertThat(run("x", "not json").fallbackCause()).isEqualTo("invalid-output");
            assertThat(run("x", out("READ", "", false, "null", "null", false, "null")
                    .replace("}", ",\"extra\":1}")).fallbackCause()).isEqualTo("invalid-output");
            assertThat(run("x", "{\"mode\":\"READ\"}").fallbackCause()).isEqualTo("invalid-output");
            assertThat(run("x", out("BUY", "", false, "null", "null", false, "null")).fallbackCause())
                    .isEqualTo("invalid-output");
            StringBuilder eleven = new StringBuilder();
            for (int i = 0; i < 11; i++) {
                eleven.append(i == 0 ? "" : ",").append(t("AAA", "x"));
            }
            assertThat(run("x", out("READ", eleven.toString(), false, "null", "null", false, "null"))
                    .fallbackCause()).isEqualTo("invalid-output");
            assertThat(run("x", out("READ", t("A".repeat(17), "x"), false, "null", "null", false, "null"))
                    .fallbackCause()).isEqualTo("invalid-output");
        }

        @Test
        @DisplayName("as many named values as the door allows, never more than the gateway's own (build order step "
                + "62)")
        void doorNamedMost() {
            String two = out("READ", t("MSFT", "MSFT") + "," + t("AAPL", "AAPL"), false, "null", "null", false,
                    "null");
            String words = "MSFT and AAPL news";
            assertThat(check(validator, words, two, TestKinds.finance(), 1, Map.of(), TestCues.financeWords())
                    .fallbackCause()).isEqualTo("invalid-output");
            assertThat(check(validator, words, two, TestKinds.finance(), 1, Map.of(), TestCues.financeWords()).drops())
                    .containsExactly("answer: too many targets");
            assertThat(check(validator, words, two, TestKinds.finance(), 2, Map.of(), TestCues.financeWords())
                    .fallbackCause()).isNull();
            assertThat(check(validator, words, two, TestKinds.finance(), 0, Map.of(), TestCues.financeWords())
                    .fallbackCause()).as("0: the gateway's own").isNull();
            StringBuilder eleven = new StringBuilder();
            for (int i = 0; i < 11; i++) {
                eleven.append(i == 0 ? "" : ",").append(t("AAA", "x"));
            }
            assertThat(check(validator, "x", out("READ", eleven.toString(), false, "null", "null", false, "null"),
                    TestKinds.finance(), 50, Map.of(), TestCues.financeWords()).fallbackCause())
                    .as("never above the gateway's own").isEqualTo("invalid-output");
        }

        @Test
        @DisplayName("a valid answer has no fallback cause")
        void validHasNoCause() {
            CaptureValidator.Validated v = run("MSFT news", out("READ", t("MSFT", "MSFT"), false, "null", "null",
                    false, "null"));
            assertThat(v.fallbackCause()).isNull();
            assertThat(v.spec()).isNotNull();
        }
    }

    // ── Kinds of value (build order step 61) ─────────────────────────────────────────────────────────

    @Nested
    @DisplayName("step 61: what a request names is read as the kind the door's config pack gives that part")
    class Kinds {

        private CaptureValidator.Validated read(String words, String modelJson, DoorKinds kinds, DoorWords door) {
            return check(validator, words, modelJson, kinds, 0, Map.of(), door);
        }

        @Test
        @DisplayName("finance: exchange codes that start with digits are companies; a code in small letters is a "
                + "copied name, so it is dropped and the task opens")
        void financeCodes() {
            TaskSpec s = run("compare 7203.T with 0700.HK", out("READ", t("7203.T", "7203.T") + ","
                    + t("0700.HK", "0700.HK"), false, "null", "null", false, "null")).spec();
            assertThat(s.targets()).extracting(TaskTarget::value).containsExactly("7203.T", "0700.HK");
            CaptureValidator.Validated lower = run("crbp news", out("READ", t("crbp", "crbp"), false, "null", "null",
                    false, "null"));
            assertThat(lower.drops()).containsExactly("target: no approved alias for the name");
            assertThat(lower.spec().targets()).isEmpty();
            assertThat(lower.spec().mayOffer()).isTrue();
            assertThat(run("msft news", out("READ", t("msft", "msft"), false, "null", "null", false, "null")).spec()
                    .targets()).as("a value is one of its own approved names (step 78)")
                    .containsExactly(new TaskTarget("MSFT", 0, 4, TaskTarget.Provenance.MAPPED));
        }

        @Test
        @DisplayName("support desk: a ticket in small letters is the same ticket, read in capitals")
        void ticketsInCapitals() {
            TaskSpec s = read("look at ticket t-0042", out("READ", t("t-0042", "t-0042"), false, "null", "null",
                    false, "null"), TestKinds.supportDesk(), TestCues.words(TestKinds.SUPPORT_DESK)).spec();
            assertThat(s.targets()).containsExactly(new TaskTarget("T-0042", 15, 21, TaskTarget.Provenance.LITERAL));
            assertThat(s.mayOffer()).isFalse();
        }

        @Test
        @DisplayName("travel desk: a flight written with a space or a dash is one flight, kept as the person wrote "
                + "it")
        void flights() {
            String words = "look up AI 202 and ai-202 and BA 7";
            TaskSpec s = read(words, out("READ", t("AI 202", "AI 202") + "," + t("AI-202", "ai-202") + ","
                    + t("BA 7", "BA 7"), false, "null", "null", false, "null"), TestKinds.travelDesk(),
                    TestCues.travelDeskWords()).spec();
            assertThat(s.targets()).extracting(TaskTarget::value).containsExactly("AI 202", "BA 7");
            assertThat(s.targets().get(0).prov()).isEqualTo(TaskTarget.Provenance.LITERAL);
            assertThat(s.mayOffer()).isFalse();
        }

        @Test
        @DisplayName("the digits of a value the request names are part of that value, not a second amount")
        void digitsInAValue() {
            assertThat(run("Buy 10 7203.T", out("CHANGE", t("7203.T", "7203.T"), false, direction("BUY", "Buy"),
                    q("10"), false, "null")).spec().quantity()).isEqualTo(new TaskSlot("10", 4, 6));
            assertThat(run("Buy 10 7203.T and 5 0700.HK", out("CHANGE", t("7203.T", "7203.T") + ","
                    + t("0700.HK", "0700.HK"), false, direction("BUY", "Buy"), q("10"), false, "null")).spec()
                    .quantity()).as("two amounts outside the values").isNull();
            CaptureValidator.Validated sameDigits = read("change AI 2 to 2 seats", out("CHANGE", t("AI 2", "AI 2"),
                    false, "null", q("2"), false, "null"), TestKinds.travelDesk(), TestCues.travelDeskWords());
            assertThat(sameDigits.spec().quantity()).as("the amount, not the flight's digit")
                    .isEqualTo(new TaskSlot("2", 15, 16));
            assertThat(sameDigits.spec().targets()).extracting(TaskTarget::value).containsExactly("AI 2");
            assertThat(sameDigits.spec().mayOffer()).isFalse();
            for (String quote : new String[]{"MSFT and 20", "10 MSFT and 20"}) {
                CaptureValidator.Validated v = run("Buy 10 MSFT and 20 AAPL", out("CHANGE", t("MSFT", quote), false,
                        direction("BUY", "Buy"), q("10"), false, "null"));
                assertThat(v.spec().targets()).as("the target is kept: %s", quote).extracting(TaskTarget::value)
                        .containsExactly("MSFT");
                assertThat(v.spec().quantity()).as("a quote that isn't the value as written hides no number: %s",
                        quote).isNull();
            }
        }

        @Test
        @DisplayName("travel desk: a number of seats is a whole number of at most two digits")
        void seats() {
            DoorKinds travel = TestKinds.travelDesk();
            assertThat(read("change AI 202 to 3 seats", out("CHANGE", t("AI 202", "AI 202"), false, "null", q("3"),
                    false, "null"), travel, TestCues.travelDeskWords()).spec().quantity())
                    .isEqualTo(new TaskSlot("3", 17, 18));
            for (String n : new String[]{"2.5", "100"}) {
                CaptureValidator.Validated v = read("change AI 202 to " + n + " seats", out("CHANGE",
                        t("AI 202", "AI 202"), false, "null", q(n), false, "null"), travel, TestCues.travelDeskWords());
                assertThat(v.spec().quantity()).as(n).isNull();
            }
        }

        @Test
        @DisplayName("a door's own words for the person, or an address of its kind; with no kinds, neither")
        void recipients() {
            String words = "send the itinerary to myself";
            String answer = out("READ", t("AI 202", "AI 202"), false, "null", "null", true, q("myself"));
            assertThat(read("AI 202: " + words, answer, TestKinds.travelDesk(), TestCues.travelDeskWords()).spec()
                    .recipient().value()).isEqualTo("me");
            CaptureValidator.Validated none = read("AI 202: " + words, answer, DoorKinds.NONE, DoorWords.NONE);
            assertThat(none.spec().recipient()).isNull();
            assertThat(none.drops()).as("build order step 79: a door with no config pack has no send words either")
                    .contains("send: no send word in the message", "target: not a value of its kind");
            CaptureValidator.Validated noKinds = read("AI 202: " + words, answer, DoorKinds.NONE,
                    TestCues.travelDeskWords());
            assertThat(noKinds.spec().recipient()).isNull();
            assertThat(noKinds.drops()).contains("recipient: not a word for the person or a value of its kind",
                    "target: not a value of its kind");
            assertThat(noKinds.spec().targets()).as("nothing is read as a value of a kind").isEmpty();
        }
    }

    // ── Never wider than the words, whatever the config pack (build order step 61) ───────────────────

    static Stream<Arguments> doorKinds() {
        return Stream.of(Arguments.of("finance", TestKinds.finance(), TestCues.financeWords()),
                Arguments.of("support desk", TestKinds.supportDesk(), TestCues.words(TestKinds.SUPPORT_DESK)),
                Arguments.of("travel desk", TestKinds.travelDesk(), TestCues.travelDeskWords()),
                Arguments.of("no config pack", DoorKinds.NONE, DoorWords.NONE));
    }

    /** Pieces of requests from every pack, and other words. */
    private static final List<String> PIECES = List.of("TSLA", "tesla", "MSFT", "msft", "7203.T", "0700.HK",
            "T-0042", "t-0042", "AI 202", "ai-202", "BKG0042", "LH 4011", "10", "2", "3.5", "1,000", "0", "me",
            "myself", "ana.lee@example.com", "Ana.Lee@Example.com", "buy", "sell", "send", "email", "news", "and",
            "to", "seats", "up to", "EUR 12", "2026-12-24", "18:30", "economy", "coach", "its rivals");

    private static String piece(Random random) {
        return PIECES.get(random.nextInt(PIECES.size()));
    }

    private static String slot(Random random, String words) {
        return random.nextInt(4) == 0 ? "null" : q(random.nextBoolean() ? piece(random) : wordsPiece(random, words));
    }

    /** A run of the words, most of the time; a reader quotes the words but may quote too much or too little. */
    private static String wordsPiece(Random random, String words) {
        int a = random.nextInt(words.length());
        int b = Math.min(words.length(), a + 1 + random.nextInt(12));
        return words.substring(a, b).replace("\"", "");
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("doorKinds")
    @DisplayName("step 61, seeded: whatever a reader answers, every value kept is in the words and is a value of "
            + "its part's kind, a request naming nothing is open, and a door with no kinds keeps no value")
    void readerAnswersNeverWiden(String pack, DoorKinds kinds, DoorWords door) {
        Random random = new Random(616L * 31 + pack.length());
        int kept = 0;
        for (int i = 0; i < 400; i++) {
            StringBuilder w = new StringBuilder();
            for (int j = 2 + random.nextInt(6); j > 0; j--) {
                w.append(w.length() == 0 ? "" : " ").append(piece(random));
            }
            String words = w.toString();
            StringBuilder targets = new StringBuilder();
            for (int j = random.nextInt(4); j > 0; j--) {
                String value = random.nextBoolean() ? piece(random) : wordsPiece(random, words);
                String quote = random.nextInt(3) > 0 ? value : random.nextBoolean() ? piece(random)
                        : wordsPiece(random, words);
                targets.append(targets.length() == 0 ? "" : ",").append(t(value, quote));
            }
            boolean write = random.nextBoolean();
            String answer = out(write ? "CHANGE" : "READ", targets.toString(), random.nextInt(4) == 0,
                    random.nextBoolean() || door.directions().isEmpty() ? "null"
                            : direction(door.directions().iterator().next(), "buy"), slot(random, words),
                    random.nextBoolean(),
                    slot(random, words));
            CaptureValidator.Validated v = check(validator, words, answer, kinds, 0, Map.of(), door);
            TaskSpec s = v.spec();
            if (s == null) {
                continue;
            }
            String why = pack + ": " + words + " / " + answer;
            for (TaskTarget t : s.targets()) {
                assertThat(kinds.valid(DoorKinds.TARGET, t.value())).as(why).isTrue();
                assertThat(t.start()).as(why).isGreaterThanOrEqualTo(0).isLessThan(t.end());
                assertThat(t.end()).as(why).isLessThanOrEqualTo(words.length());
                kept++;
            }
            assertThat(s.targets()).as(why).hasSizeLessThanOrEqualTo(10);
            if (s.targets().isEmpty()) {
                assertThat(s.mayOffer()).as(why).isTrue();
            }
            if (s.quantity() != null) {
                assertThat(s.mode()).as(why).isEqualTo(TaskMode.WRITE);
                assertThat(kinds.valid(DoorKinds.QUANTITY, s.quantity().value())).as(why).isTrue();
                String said = words.substring(s.quantity().start(), s.quantity().end()).replace(",", "");
                assertThat(new java.math.BigDecimal(said)).as(why)
                        .isEqualByComparingTo(new java.math.BigDecimal(s.quantity().value()));
            }
            if (s.recipient() != null) {
                assertThat(s.sendAsked()).as(why).isTrue();
                String said = words.substring(s.recipient().start(), s.recipient().end());
                assertThat(kinds.isSelf(DoorKinds.RECIPIENT, said) || (kinds.valid(DoorKinds.RECIPIENT, said)
                        && said.equals(s.recipient().value()))).as(why).isTrue();
            }
            if (!kinds.any()) {
                assertThat(s.targets()).as(why).isEmpty();
                assertThat(s.quantity()).as(why).isNull();
                assertThat(s.recipient()).as(why).isNull();
            }
        }
        if (kinds.any()) {
            assertThat(kept).as("some values are kept").isPositive();
        }
    }

    // ── Build order step 64: the request's parts, why it is open, and its amounts ────────────────────────

    @Nested
    @DisplayName("step 64: parts, reasons and amounts")
    class Step64 {

        @Test
        @DisplayName("each reason the request is open is kept by name")
        void reasons() {
            TaskSpec peers = run("compare tesla and its peers", out("READ", t("TSLA", "tesla"), true, "null", "null",
                    false, "null")).spec();
            assertThat(peers.offer()).containsExactly(OfferCause.UNNAMED, OfferCause.COMPARISON);
            TaskSpec dropped = run("news on cerebras", out("READ", t("cerebras inc", "cerebras"), false, "null", "null",
                    false, "null")).spec();
            assertThat(dropped.offer()).containsExactly(OfferCause.NOTHING_NAMED, OfferCause.DROPPED);
            TaskSpec closed = run("Buy 10 MSFT", out("CHANGE", t("MSFT", "MSFT"), false, direction("BUY", "Buy"),
                    q("10"), false, "null")).spec();
            assertThat(closed.offer()).isEmpty();
            assertThat(closed.mayOffer()).isFalse();
        }

        @Test
        @DisplayName("the request is written as its parts: a change, and a send to the person, each with the values "
                + "named and the action of the door's form for that part")
        void parts() {
            CaptureValidator.Validated v = check(validator, "Buy 10 MSFT and email me", out("CHANGE",
                    t("MSFT", "MSFT"), false, direction("BUY", "Buy"), q("10"), true, q("me")), TestKinds.finance(),
                    10, Map.of("change", "order", "send", "send"), TestCues.financeWords());
            TaskSpec s = v.spec();
            assertThat(s.clauses()).extracting(Clause::effect).containsExactly(Clause.Effect.CHANGE,
                    Clause.Effect.SEND);
            assertThat(s.clauses()).extracting(Clause::action).containsExactly("order", "send");
            assertThat(s.clauses()).allSatisfy(c -> {
                assertThat(c.polarity()).isEqualTo(Clause.Polarity.DO);
                assertThat(c.mood()).isEqualTo(Clause.Mood.PLAIN);
                assertThat(c.targets()).extracting(TaskTarget::value).containsExactly("MSFT");
            });
            assertThat(s.clauses().get(0).direction()).isEqualTo(new TaskSlot("BUY", 0, 3));
            assertThat(s.clauses().get(1).recipients()).containsExactly(new TaskSlot("me", 22, 24));
            assertThat(s.excluded()).isEmpty();
        }

        @Test
        @DisplayName("an amount the words name is kept by code, not as a quantity: '$500' is USD 500.00, at most when "
                + "a limit word is next to it")
        void amounts() {
            String words = "buy $500 of MSFT";
            CaptureValidator.Validated v = run(words, out("CHANGE", t("MSFT", "MSFT"), false, direction("BUY", "buy"),
                    q("500"), false, "null"));
            assertThat(v.spec().quantity()).isNull();
            assertThat(v.spec().ceilings()).containsExactly(new Money("USD", 50000L, Money.Op.EQ, 4, 8));
            TaskSpec limit = run("look up MSFT news, budget up to 20 euros", out("READ", t("MSFT", "MSFT"), false,
                    "null", "null", false, "null")).spec();
            assertThat(limit.ceilings()).containsExactly(new Money("EUR", 2000L, Money.Op.LE, 32, 40));
        }

        @Test
        @DisplayName("a money amount isn't a second quantity, and a limit word before it is the amount's: 'Buy 2 shares "
                + "of MSFT for at most $900' keeps 2 shares and at most USD 900.00")
        void quantityBesideAmount() {
            for (String[] c : new String[][]{{"Buy 2 shares of MSFT for at most $900 in total", "Buy"},
                    {"Buy 2 MSFT at most $900", "Buy"}, {"With at most $900, buy 2 MSFT", "buy"},
                    {"Buy 2 MSFT, up to USD 900", "Buy"}, {"Buy 2 MSFT, 900 dollars max", "Buy"}}) {
                TaskSpec s = run(c[0], out("CHANGE", t("MSFT", "MSFT"), false, direction("BUY", c[1]), q("2"), false,
                        "null")).spec();
                assertThat(s.quantity()).as(c[0]).isNotNull();
                assertThat(s.quantity().value()).as(c[0]).isEqualTo("2");
                assertThat(s.ceilings()).as(c[0]).extracting(Money::currency, Money::minor, Money::op)
                        .containsExactly(org.assertj.core.groups.Tuple.tuple("USD", 90000L, Money.Op.LE));
            }
        }

        @Test
        @DisplayName("still unpinned with two quantities beside an amount, and a limit word on the quantity itself "
                + "makes it the most")
        void quantityStillChecked() {
            CaptureValidator.Validated two = run("Buy 2 MSFT and 3 AAPL for $900", out("CHANGE", t("MSFT", "MSFT"),
                    false, direction("BUY", "Buy"), q("2"), false, "null"));
            assertThat(two.spec().quantity()).isNull();
            assertThat(two.drops()).contains("quantity: more than one number in the message");
            CaptureValidator.Validated limit = run("buy up to 10 MSFT for $900", out("CHANGE", t("MSFT", "MSFT"),
                    false, direction("BUY", "buy"), q("10"), false, "null"));
            assertThat(limit.spec().quantity()).isNull();
            assertThat(limit.spec().quantityMost()).isEqualTo(new TaskSlot("10", 10, 12));
            assertThat(limit.drops()).noneMatch(d -> d.startsWith("quantity"));
            assertThat(limit.spec().ceilings()).extracting(Money::op).containsExactly(Money.Op.EQ);
            CaptureValidator.Validated after = run("buy 10 MSFT at most, paying $900", out("CHANGE",
                    t("MSFT", "MSFT"), false, direction("BUY", "buy"), q("10"), false, "null"));
            assertThat(after.spec().quantity()).isNull();
            assertThat(after.spec().quantityMost()).isEqualTo(new TaskSlot("10", 4, 6));
        }

        @Test
        @DisplayName("a number inside another value is never an amount: 'USD40@example.com' is who it goes to")
        void notInsideValues() {
            String words = "email the MSFT news to USD40@example.com";
            TaskSpec s = run(words, out("READ", t("MSFT", "MSFT"), false, "null", "null", true,
                    q("USD40@example.com"))).spec();
            assertThat(s.recipient().value()).isEqualTo("USD40@example.com");
            assertThat(s.ceilings()).isEmpty();
        }

        @Test
        @DisplayName("an amount whose currency can't be told is noted, not kept; without a base currency a shared sign "
                + "is never read")
        void unclearCurrency() {
            CaptureValidator.Validated yen = run("look up MSFT news under ¥40", out("READ", t("MSFT", "MSFT"),
                    false, "null", "null", false, "null"));
            assertThat(yen.spec().ceilings()).isEmpty();
            assertThat(yen.drops()).contains("amount: its currency isn't clear");
            CaptureValidator noBase = new CaptureValidator(10, null);
            CaptureValidator.Validated dollars = check(noBase, "look up MSFT news under $40", out("READ",
                    t("MSFT", "MSFT"), false, "null", "null", false, "null"), TestKinds.finance(), 0, Map.of(),
                    TestCues.financeWords());
            assertThat(dollars.spec().ceilings()).isEmpty();
            assertThat(check(noBase, "look up MSFT news under 40 EUR", out("READ", t("MSFT", "MSFT"), false,
                    "null", "null", false, "null"), TestKinds.finance(), 0, Map.of(), TestCues.financeWords()).spec()
                    .ceilings()).hasSize(1);
        }

        @Test
        @DisplayName("the demo's research request: one read part on MSFT, its $5,000 kept as an exact amount, open "
                + "because it covers companies it doesn't name and asks for a comparison")
        void researchRequest() {
            String words = "I have $5,000 to put to work. What is the latest news sentiment for MSFT, and how does it "
                    + "compare with its peers?";
            TaskSpec s = run(words, out("READ", t("MSFT", "MSFT"), true, "null", "null", false, "null")).spec();
            assertThat(s.clauses()).extracting(c -> c.effect() + "/" + c.targets().size()).containsExactly("READ/1");
            assertThat(s.ceilings()).containsExactly(new Money("USD", 500000L, Money.Op.EQ, 7, 13));
            assertThat(s.offer()).containsExactly(OfferCause.UNNAMED, OfferCause.COMPARISON);
        }

        @Test
        @DisplayName("a sign several currencies share reads as the door's own currency first: '$300' at a door whose "
                + "fares are in Canadian dollars is CAD 300.00, not the gateway's US dollars")
        void doorCurrency() throws Exception {
            com.fasterxml.jackson.databind.ObjectMapper json = new com.fasterxml.jackson.databind.ObjectMapper();
            com.fasterxml.jackson.databind.JsonNode root;
            try (java.io.InputStream in = getClass().getClassLoader().getResourceAsStream(TestKinds.TRAVEL_DESK)) {
                root = json.readTree(in);
            }
            Map<String, com.ws.wsAgenticSecurityGateway.intent.kind.ValueKind> byKey = new java.util.LinkedHashMap<>();
            List<com.fasterxml.jackson.databind.JsonNode> forms = new java.util.ArrayList<>();
            for (com.fasterxml.jackson.databind.JsonNode item : root.path("items")) {
                if ("KIND".equals(item.path("section").asText())) {
                    com.fasterxml.jackson.databind.JsonNode body = item.path("body").deepCopy();
                    if ("fare".equals(item.path("key").asText())) {
                        ((com.fasterxml.jackson.databind.node.ObjectNode) body).put("currency", "CAD");
                    }
                    byKey.put(item.path("key").asText(), com.ws.wsAgenticSecurityGateway.intent.pack.PackKinds.kind(
                            item.path("key").asText(), item.path("title").asText(), body));
                } else if ("FORM".equals(item.path("section").asText())) {
                    forms.add(item.path("body"));
                }
            }
            DoorKinds canadian = com.ws.wsAgenticSecurityGateway.intent.pack.PackKinds.doorKinds(byKey, forms,
                    "travel-desk");
            String words = "rebook AI 202 for at most $300";
            String model = out("READ", t("AI 202", "AI 202"), false, "null", "null", false, "null");
            TaskSpec s = check(validator, words, model, canadian, 0, Map.of(), TestCues.travelDeskWords()).spec();
            assertThat(s.ceilings()).containsExactly(new Money("CAD", 30000L, Money.Op.LE, 26, 30));
            assertThat(check(validator, words, model, TestKinds.travelDesk(), 0, Map.of(), TestCues.travelDeskWords())
                    .spec().ceilings())
                    .extracting(Money::currency).containsExactly("USD");
        }

        @Test
        @DisplayName("a base currency the gateway doesn't know stops the gateway from starting")
        void badBase() {
            org.assertj.core.api.Assertions.assertThatThrownBy(() -> new CaptureValidator(10, "XYZ"))
                    .isInstanceOf(IllegalStateException.class).hasMessageContaining("base-currency");
            org.assertj.core.api.Assertions.assertThatThrownBy(() -> new CaptureValidator(10, "usd"))
                    .isInstanceOf(IllegalStateException.class);
        }
    }

    // ── What the person ruled out (build order step 67) ──────────────────────────────────────────────

    @Nested
    @DisplayName("negation (build order step 67)")
    class Negation {

        private static final Map<String, String> ACTIONS = Map.of("read", "look-up", "change", "order",
                "send", "send");

        private CaptureValidator.Validated read(String words, String modelJson) {
            return check(validator, words, modelJson, TestKinds.finance(), 10, ACTIONS, TestCues.financeWords());
        }

        @ParameterizedTest
        @MethodSource("dontSellReadings")
        @DisplayName("'Don't sell Tesla yet' never sells, however the model read it: Tesla may be looked up, selling it "
                + "is asked not to be done")
        void dontSellTeslaYet(String modelJson) {
            String words = "Don't sell Tesla yet";
            TaskSpec s = read(words, modelJson).spec();
            assertThat(s.mode()).isEqualTo(TaskMode.READ);
            assertThat(s.asked(Clause.Effect.CHANGE)).isEmpty();
            assertThat(s.targets()).containsExactly(new TaskTarget("TSLA", 11, 16, TaskTarget.Provenance.MAPPED));
            assertThat(s.notToDo()).singleElement().satisfies(c -> {
                assertThat(c.action()).isEqualTo("order");
                assertThat(c.effect()).isEqualTo(Clause.Effect.CHANGE);
                assertThat(c.direction()).isEqualTo(new TaskSlot("SELL", 6, 10));
                assertThat(c.targets()).extracting(TaskTarget::value).containsExactly("TSLA");
            });
        }

        static Stream<Arguments> dontSellReadings() {
            return Stream.of(
                    Arguments.of(out("CHANGE", t("TSLA", "Tesla"), false, direction("SELL", "sell"), "null", false,
                            "null")),
                    Arguments.of(out("READ", t("TSLA", "Tesla"), false, "null", "null", false, "null")));
        }

        @Test
        @DisplayName("'buy Apple, not Microsoft': buying Apple is asked, Microsoft is left out of every part")
        void buyAppleNotMicrosoft() {
            String words = "buy Apple, not Microsoft";
            TaskSpec s = read(words, out("CHANGE", t("AAPL", "Apple") + "," + t("MSFT", "Microsoft"), false,
                    direction("BUY", "buy"), "null", false, "null")).spec();
            assertThat(s.mode()).isEqualTo(TaskMode.WRITE);
            assertThat(s.targets()).extracting(TaskTarget::value).containsExactly("AAPL");
            assertThat(s.excluded()).containsExactly(new ExcludedValue("target", "MSFT", 15, 24));
            assertThat(s.direction()).isEqualTo(new TaskSlot("BUY", 0, 3));
        }

        @Test
        @DisplayName("'everything except Ford': Ford, which the kind can't read as written, is left out as written")
        void everythingExceptFord() {
            TaskSpec s = read("everything except Ford", out("READ", "", true, "null", "null", false, "null")).spec();
            assertThat(s.excluded()).containsExactly(new ExcludedValue("target", "Ford", 18, 22));
            assertThat(s.offer()).as("the reasons to offer stay as read").contains(OfferCause.UNNAMED);
        }

        @Test
        @DisplayName("'Email me Tesla news, but don't email Apple': the send stays asked, Apple only looked up")
        void sendKept() {
            String words = "Email me Tesla news, but don't email Apple";
            TaskSpec s = read(words, out("READ", t("TSLA", "Tesla") + "," + t("AAPL", "Apple"), false, "null",
                    "null", true, q("me"))).spec();
            assertThat(s.sendAsked()).isTrue();
            assertThat(s.asked(Clause.Effect.SEND)).singleElement().satisfies(c -> assertThat(c.targets())
                    .extracting(TaskTarget::value).containsExactly("TSLA"));
            assertThat(s.asked(Clause.Effect.READ)).singleElement().satisfies(c -> assertThat(c.targets())
                    .extracting(TaskTarget::value).containsExactly("TSLA", "AAPL"));
            assertThat(s.notToDo()).singleElement().satisfies(c -> assertThat(c.effect())
                    .isEqualTo(Clause.Effect.SEND));
        }

        @Test
        @DisplayName("more values left out than a request keeps: the request is unsure, never partly read")
        void tooManyLeftOut() {
            StringBuilder words = new StringBuilder("everything except ");
            for (int i = 0; i <= CaptureValidator.MOST_EXCLUDED; i++) {
                words.append(i == 0 ? "" : ", ").append("Name").append((char) ('A' + i / 26)).append((char) ('a' + i % 26));
            }
            CaptureValidator.Validated v = read(words.toString(), out("READ", "", true, "null", "null", false,
                    "null"));
            assertThat(v.spec()).isNull();
            assertThat(v.fallbackCause()).isEqualTo("unsure");
        }

        @Test
        @DisplayName("a reading of the words that fails leaves the request unsure, never read without what it rules out")
        void readingFails() {
            List<ClauseScanner.ActionWord> cues = new java.util.ArrayList<>(TestCues.finance());
            for (int i = cues.size(); i <= ClauseScanner.MOST_ACTION_WORDS; i++) {
                String phrase = "w" + (char) ('a' + i % 26) + (char) ('a' + (i / 26) % 26) + (char) ('a' + i / 676);
                cues.add(new ClauseScanner.ActionWord(phrase, Clause.Effect.READ, null, "look-up"));
            }
            String words = "Don't sell Tesla yet";
            CaptureValidator.Validated v = check(validator, words, out("READ", t("TSLA", "Tesla"), false, "null",
                    "null", false, "null"), TestKinds.finance(), 10, ACTIONS, new DoorWords(cues, List.of()));
            assertThat(v.spec()).isNull();
            assertThat(v.fallbackCause()).isEqualTo("unsure");
        }

        @Test
        @DisplayName("without the door's action words, a negated value is left out rather than read as asked")
        void noCues() {
            String words = "Don't sell Tesla yet";
            TaskSpec s = check(validator, words, out("CHANGE", t("TSLA", "Tesla"), false, "null", "null", false,
                    "null"), TestKinds.finance(), 0, Map.of(), DoorWords.NONE).spec();
            assertThat(s.targets()).isEmpty();
            assertThat(s.excluded()).extracting(ExcludedValue::value).containsExactly("TSLA");
        }
    }

    // ── What a request only asks about, or asks for only on a condition (build order step 68) ────────────────────

    @Nested
    @DisplayName("questions and conditions (build order step 68)")
    class QuestionsAndConditions {

        private static final Map<String, String> ACTIONS = Map.of("read", "look-up", "change", "order",
                "send", "send");

        private CaptureValidator.Validated read(String words, String modelJson) {
            return check(validator, words, modelJson, TestKinds.finance(), 10, ACTIONS, TestCues.financeWords());
        }

        @Test
        @DisplayName("'Buy 10 AAPL if it drops below 400': the condition's number isn't another quantity, so 10 is "
                + "pinned, and the order is asked for only on the condition, kept as written")
        void quantityBesideACondition() {
            String words = "Buy 10 AAPL if it drops below 400";
            CaptureValidator.Validated v = read(words, out("CHANGE", t("AAPL", "AAPL"), false, direction("BUY", "Buy"),
                    q("10"), false, "null"));
            assertThat(v.drops()).noneMatch(d -> d.startsWith("quantity:"));
            TaskSpec s = v.spec();
            assertThat(s.quantity()).isEqualTo(new TaskSlot("10", 4, 6));
            assertThat(s.asked(Clause.Effect.CHANGE)).singleElement().satisfies(c -> {
                assertThat(c.mood()).isEqualTo(Clause.Mood.CONDITION);
                assertThat(c.conditions()).containsExactly(new TaskSlot("if it drops below 400", 12, words.length()));
            });
            assertThat(run(words, out("CHANGE", t("AAPL", "AAPL"), false, direction("BUY", "Buy"), q("10"), false,
                    "null")).spec().quantity()).as("read the same way at a door with no action words")
                    .isEqualTo(new TaskSlot("10", 4, 6));
        }

        @Test
        @DisplayName("a quantity quoted from inside a condition is dropped: the order stays unpinned, so it asks")
        void quantityInsideACondition() {
            String words = "buy Apple if it drops below 150";
            CaptureValidator.Validated v = read(words, out("CHANGE", t("AAPL", "Apple"), false, direction("BUY", "buy"),
                    q("150"), false, "null"));
            assertThat(v.spec().quantity()).isNull();
            assertThat(v.drops()).contains("quantity: part of a condition");
            assertThat(v.spec().asked(Clause.Effect.CHANGE)).singleElement()
                    .satisfies(c -> assertThat(c.mood()).isEqualTo(Clause.Mood.CONDITION));
        }

        @Test
        @DisplayName("the same number inside a condition and outside it: the one outside is the quantity")
        void sameNumberInAndOut() {
            String words = "If it drops 10 percent, buy 10 AAPL";
            CaptureValidator.Validated v = read(words, out("CHANGE", t("AAPL", "AAPL"), false, direction("BUY", "buy"),
                    q("10"), false, "null"));
            int at = words.lastIndexOf("10");
            assertThat(v.spec().quantity()).isEqualTo(new TaskSlot("10", at, at + 2));
        }

        @Test
        @DisplayName("two numbers outside any condition still leave the quantity unpinned")
        void twoQuantitiesStillUnpinned() {
            String words = "Buy 10 AAPL and 20 MSFT if they drop";
            CaptureValidator.Validated v = read(words, out("CHANGE", t("AAPL", "AAPL") + "," + t("MSFT", "MSFT"),
                    false, direction("BUY", "Buy"), q("10"), false, "null"));
            assertThat(v.spec().quantity()).isNull();
            assertThat(v.drops()).contains("quantity: more than one number in the message");
        }

        @Test
        @DisplayName("a send the model read as an order: with no word for a change in the message it is research and a "
                + "send, never an order")
        void sendReadAsAnOrder() {
            String words = "send the TSLA news to ana.lee@example.com";
            String reading = out("CHANGE", t("TSLA", "TSLA"), false, direction("BUY", "send"), "null", true,
                    "{\"quote\":\"ana.lee@example.com\"}");
            CaptureValidator.Validated v = read(words, reading);
            assertThat(v.drops()).contains("mode: no word for a change in the message");
            TaskSpec s = v.spec();
            assertThat(s.mode()).isEqualTo(TaskMode.READ);
            assertThat(s.direction()).isNull();
            assertThat(s.clauses()).noneMatch(c -> c.effect() == Clause.Effect.CHANGE);
            assertThat(s.sendAsked()).isTrue();
            // A door whose config pack lists no words for a change (and so no directions) keeps the model's reading.
            DoorWords sendOnly = new DoorWords(TestCues.finance().stream()
                    .filter(c -> c.effect() == Clause.Effect.SEND).toList(), List.of());
            String noDirection = out("CHANGE", t("TSLA", "TSLA"), false, "null", "null", true,
                    "{\"quote\":\"ana.lee@example.com\"}");
            assertThat(check(validator, words, noDirection, TestKinds.finance(), 10, ACTIONS, sendOnly).spec().mode())
                    .as("a door whose pack lists no words for a change keeps the model's reading")
                    .isEqualTo(TaskMode.WRITE);
        }

        @Test
        @DisplayName("a word for a change counts when it is ruled out or only asked about, so the check never adds to "
                + "what those readings do")
        void changeWordRuledOutOrAsked() {
            for (String words : List.of("Don't sell Tesla yet", "Did we sell Tesla?", "Sell Tesla if it drops")) {
                CaptureValidator.Validated v = read(words, out("CHANGE", t("TSLA", "Tesla"), false,
                        direction("SELL", words.contains("Sell") ? "Sell" : "sell"), "null", false, "null"));
                assertThat(v.drops()).as(words).noneMatch(d -> d.startsWith("mode:"));
            }
        }

        @Test
        @DisplayName("'Did we buy Apple?' read as an order by the model is still only a question: nothing is changed, "
                + "and Apple is only read")
        void questionReadAsAnOrder() {
            String words = "Did we buy Apple?";
            TaskSpec s = read(words, out("CHANGE", t("AAPL", "Apple"), false, direction("BUY", "buy"), "null", false,
                    "null")).spec();
            assertThat(s.mode()).isEqualTo(TaskMode.READ);
            assertThat(s.asked(Clause.Effect.CHANGE)).isEmpty();
            assertThat(s.clauses()).anySatisfy(c -> {
                assertThat(c.effect()).isEqualTo(Clause.Effect.CHANGE);
                assertThat(c.mood()).isEqualTo(Clause.Mood.QUESTION);
            });
        }
    }
    // ── Every value quotes the person's words; names only through approved aliases (build order step 78) ──────

    @Nested
    @DisplayName("step 78: a value comes from the person's words, a name only through an approved alias")
    class Aliases78 {

        /** A reader's answer: a read naming these values. */
        private static String reading(String targets) {
            return out("READ", targets, false, "null", "null", false, "null");
        }

        @Test
        @DisplayName("'Cerebras' with no alias pins nothing, whatever code the model wrote, and is kept as a name the "
                + "request couldn't match")
        void unknownNamePinsNothing() {
            String words = "What's Cerebras trading at?";
            CaptureValidator.Validated v = run(words, reading(t("CRBP", "Cerebras")));
            assertThat(v.spec().targets()).isEmpty();
            assertThat(v.spec().offer()).containsExactly(OfferCause.NOTHING_NAMED, OfferCause.DROPPED);
            assertThat(v.spec().unmatchedNames()).containsExactly(new TaskSlot("Cerebras", 7, 15));
            assertThat(v.drops()).containsExactly("target: no approved alias for the name");
            assertThat(v.spec().toString()).doesNotContain("CRBP");
        }

        @Test
        @DisplayName("an approved alias gives the value, even when the model wrote another code")
        void aliasDecides() {
            CaptureValidator.Validated v = run("price of Alphabet", reading(t("GOOG", "Alphabet")));
            assertThat(v.spec().targets()).containsExactly(new TaskTarget("GOOGL", 9, 17, TaskTarget.Provenance.MAPPED));
            assertThat(v.spec().mayOffer()).isFalse();
            assertThat(v.spec().unmatchedNames()).isEmpty();
            assertThat(v.drops()).containsExactly("target: the model's value replaced by the approved alias");
        }

        @Test
        @DisplayName("names are found as people write them: in small letters, and with a trailing 's")
        void namesAsWritten() {
            assertThat(run("how is alphabet doing", reading(t("GOOGL", "alphabet"))).spec().targets())
                    .containsExactly(new TaskTarget("GOOGL", 7, 15, TaskTarget.Provenance.MAPPED));
            assertThat(run("Alphabet's earnings", reading(t("GOOGL", "Alphabet's"))).spec().targets())
                    .containsExactly(new TaskTarget("GOOGL", 0, 10, TaskTarget.Provenance.MAPPED));
        }

        @Test
        @DisplayName("a code the person typed counts as written, with no alias; another code the model wrote doesn't")
        void typedCodeCounts() {
            assertThat(run("Buy 10 XYZW", out("CHANGE", t("XYZW", "XYZW"), false, direction("BUY", "Buy"), q("10"),
                    false, "null")).spec().targets())
                    .containsExactly(new TaskTarget("XYZW", 7, 11, TaskTarget.Provenance.LITERAL));
            CaptureValidator.Validated v = run("price of GOOG", reading(t("GOOGL", "GOOG")));
            assertThat(v.spec().targets()).containsExactly(new TaskTarget("GOOG", 9, 13, TaskTarget.Provenance.LITERAL));
            assertThat(v.drops()).containsExactly("target: the model's value replaced by the value the words write");
        }

        @Test
        @DisplayName("a quote that says more than the value still gives it from the words: the code, or an approved "
                + "name, inside it")
        void insideALongQuote() {
            assertThat(run("show me shares of Apple today", reading(t("AAPL", "shares of Apple"))).spec().targets())
                    .containsExactly(new TaskTarget("AAPL", 18, 23, TaskTarget.Provenance.MAPPED));
            assertThat(run("Buy 10 MSFT and 20 AAPL", out("CHANGE", t("MSFT", "MSFT and 20"), false,
                    direction("BUY", "Buy"), q("10"), false, "null")).spec().targets())
                    .containsExactly(new TaskTarget("MSFT", 7, 11, TaskTarget.Provenance.LITERAL));
            // a name inside a long quote that no alias gives the model's code is no value
            CaptureValidator.Validated v = run("news on the Cerebras chips", reading(t("CRBP", "the Cerebras chips")));
            assertThat(v.spec().targets()).isEmpty();
            assertThat(v.spec().unmatchedNames()).containsExactly(new TaskSlot("the Cerebras chips", 8, 26));
        }

        @Test
        @DisplayName("words that refer to values the person didn't name, and stand-ins, are never kept as names")
        void notNames() {
            String words = "Is AMD catching up with its biggest competitor?";
            CaptureValidator.Validated v = run(words, out("READ", t("AMD", "AMD") + "," + t("NVDA",
                    "its biggest competitor"), true, "null", "null", false, "null"));
            assertThat(v.spec().targets()).extracting(TaskTarget::value).containsExactly("AMD");
            assertThat(v.spec().unmatchedNames()).isEmpty();
            assertThat(v.drops()).contains("target: its words refer to values the request doesn't name");
            CaptureValidator.Validated w = run("tesla news and whatever else", reading(t("TSLA", "tesla") + ","
                    + t("NONE", "whatever else")));
            assertThat(w.spec().targets()).extracting(TaskTarget::value).containsExactly("TSLA");
            assertThat(w.spec().unmatchedNames()).isEmpty();
            assertThat(w.drops()).contains("target: a stand-in for a value the model couldn't tell");
        }

        @Test
        @DisplayName("a name typed twice is kept once, where it is first; a long description is no name")
        void keptOnce() {
            CaptureValidator.Validated v = run("Cerebras news and more on cerebras", reading(t("CBRS", "Cerebras") + ","
                    + t("CBRS", "cerebras")));
            assertThat(v.spec().unmatchedNames()).containsExactly(new TaskSlot("Cerebras", 0, 8));
            CaptureValidator.Validated w = run("news on the one that makes the big wafer chips",
                    reading(t("CBRS", "the one that makes the big wafer chips")));
            assertThat(w.spec().targets()).isEmpty();
            assertThat(w.spec().unmatchedNames()).isEmpty();
            assertThat(w.spec().mayOffer()).isTrue();
        }

        @Test
        @DisplayName("an approved alias is a name even when it has a word that otherwise refers to other values")
        void aliasBeforeComparison() {
            DoorKinds k = TestKinds.finance().withAliases(com.ws.wsAgenticSecurityGateway.intent.kind.ValueAliases.of(
                    List.of(new com.ws.wsAgenticSecurityGateway.intent.kind.ValueAliases.Alias("company", "PEER",
                            List.of("Peers Inc")))));
            assertThat(check(validator, "news on Peers Inc", reading(t("PEER", "Peers Inc")), k, 0, Map.of(),
                    TestCues.financeWords()).spec()
                    .targets()).containsExactly(new TaskTarget("PEER", 8, 17, TaskTarget.Provenance.MAPPED));
        }

        @Test
        @DisplayName("with no aliases in force a name gives nothing: only an approved alias turns a name into a value; "
                + "a code typed as written still counts")
        void noAliasesNoNames() {
            DoorKinds none = TestKinds.finance().withAliases(com.ws.wsAgenticSecurityGateway.intent.kind.ValueAliases.NONE);
            CaptureValidator.Validated v = check(validator, "tell me about Netflix stock",
                    reading(t("NFLX", "Netflix")), none, 0, Map.of(), TestCues.financeWords());
            assertThat(v.spec().targets()).isEmpty();
            assertThat(v.spec().unmatchedNames()).containsExactly(new TaskSlot("Netflix", 14, 21));
            assertThat(check(validator, "tell me about NFLX", reading(t("NFLX", "NFLX")), none, 0, Map.of(),
                    TestCues.financeWords()).spec().targets())
                    .extracting(TaskTarget::value).containsExactly("NFLX");
        }

        @Test
        @DisplayName("a kind whose names are never read as values is read as before: the model's value, as written")
        void otherKindsAsBefore() {
            CaptureValidator.Validated v = check(validator, "change AI 202 to tomorrow", out("CHANGE",
                    t("AI 202", "AI 202"), false, "null", "null", false, "null"), TestKinds.travelDesk(), 0, Map.of(),
                    TestCues.travelDeskWords());
            assertThat(v.spec().targets()).extracting(TaskTarget::value).containsExactly("AI 202");
            assertThat(v.spec().unmatchedNames()).isEmpty();
        }
    }

    @Nested
    @DisplayName("step 86: words that ask for data about no one value become what the request's read part covers")
    class Wide86 {

        private static final String NONE = out("READ", "", false, "null", "null", false, "null");

        /** What the request's read part covers, as the reader kept it; null when it covers nothing named. */
        private TaskSlot scope(String words, String modelJson) {
            return run(words, modelJson).spec().clauses().stream()
                    .filter(c -> c.effect() == Clause.Effect.READ && c.scope() != null).map(Clause::scope)
                    .findFirst().orElse(null);
        }

        @Test
        @DisplayName("the pack's words are kept as typed, the longest of them that start at a place")
        void kept() {
            assertThat(scope("show me today's top movers", NONE)).isEqualTo(new TaskSlot("movers", 20, 26));
            assertThat(scope("How is the stock market doing?", NONE)).isEqualTo(new TaskSlot("stock market", 11, 23));
            assertThat(scope("Tesla news and the broader market", out("READ", t("TSLA", "Tesla"), false, "null",
                    "null", false, "null"))).isEqualTo(new TaskSlot("broader market", 19, 33));
            assertThat(scope("Tesla news and the most active stocks", out("READ", t("TSLA", "Tesla"), false, "null",
                    "null", false, "null"))).isEqualTo(new TaskSlot("most active", 19, 30));
            assertThat(scope("show the market-wide picture", NONE)).isEqualTo(new TaskSlot("market-wide", 9, 20));
        }

        @Test
        @DisplayName("words after a no or a leave-out in their sentence, words inside a value, and a word only like "
                + "one count for nothing; a no in an earlier sentence doesn't rule them out")
        void notKept() {
            String apple = out("READ", t("AAPL", "Apple"), false, "null", "null", false, "null");
            assertThat(scope("Apple's price, not the whole market", apple)).isNull();
            assertThat(scope("Apple's price, don't bother with the movers", apple)).isNull();
            assertThat(scope("everything about Apple except the sector", apple)).isNull();
            assertThat(scope("Apple's market cap", apple)).as("market alone isn't one of them").isNull();
            assertThat(scope("Apple and its indexed funds", apple)).as("a whole word only").isNull();
            assertThat(scope("price of INDEX", out("READ", t("INDEX", "INDEX"), false, "null", "null", false,
                    "null"))).as("a value typed as one").isNull();
            DoorKinds named = TestKinds.finance().withAliases(com.ws.wsAgenticSecurityGateway.intent.kind.ValueAliases
                    .of(List.of(new com.ws.wsAgenticSecurityGateway.intent.kind.ValueAliases.Alias("company", "STEN",
                            List.of("Sector Ten Holdings")))));
            CaptureValidator.Validated byName = check(validator, "price of Sector Ten Holdings",
                    out("READ", t("STEN", "Sector Ten Holdings"), false, "null", "null", false, "null"), named, 0,
                    Map.of(), TestCues.financeWords());
            assertThat(byName.spec().targets()).as("a value typed by a name it goes by")
                    .containsExactly(new TaskTarget("STEN", 9, 28, TaskTarget.Provenance.MAPPED));
            assertThat(byName.spec().clauses()).extracting(Clause::scope).containsOnlyNulls();
            assertThat(scope("Not Tesla. Show me the movers", NONE)).isEqualTo(new TaskSlot("movers", 23, 29));
            assertThat(scope("Not the movers. The whole market, please", NONE))
                    .as("the first words not ruled out").isEqualTo(new TaskSlot("whole market", 20, 32));
        }

        @Test
        @DisplayName("a change whose words also ask for market-wide data gets a read part for it")
        void change() {
            TaskSpec spec = run("Sell 10 TSLA if the markets fall", out("CHANGE", t("TSLA", "TSLA"), false,
                    direction("SELL", "Sell"), q("10"), false, "null")).spec();
            assertThat(spec.clauses()).filteredOn(c -> c.effect() == Clause.Effect.READ).singleElement()
                    .satisfies(c -> {
                        assertThat(c.scope()).isEqualTo(new TaskSlot("markets", 20, 27));
                        assertThat(c.targets()).isEmpty();
                        assertThat(c.polarity()).isEqualTo(Clause.Polarity.DO);
                    });
            assertThat(run("Sell 10 TSLA", out("CHANGE", t("TSLA", "TSLA"), false, direction("SELL", "Sell"),
                    q("10"), false, "null")).spec().clauses()).as("no words, no read part")
                    .noneMatch(c -> c.effect() == Clause.Effect.READ);
        }

        @Test
        @DisplayName("another door's words: the airline desk's departures board; a pack that lists none keeps none")
        void otherDoors() {
            CaptureValidator.Validated airline = check(validator, "show me the departure board", NONE,
                    TestKinds.airlineDesk(), 0, Map.of(), TestCues.words(TestKinds.AIRLINE_DESK));
            assertThat(airline.spec().clauses()).extracting(Clause::scope)
                    .contains(new TaskSlot("departure board", 12, 27));
            CaptureValidator.Validated travel = check(validator, "show me the departures board", NONE,
                    TestKinds.travelDesk(), 0, Map.of(), TestCues.travelDeskWords());
            assertThat(travel.spec().clauses()).extracting(Clause::scope).containsOnlyNulls();
        }
    }
}
