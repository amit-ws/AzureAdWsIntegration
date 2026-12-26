package com.ws.wsAgenticSecurityGateway.intent.capture;

import com.ws.wsAgenticSecurityGateway.intent.kind.DoorKinds;
import com.ws.wsAgenticSecurityGateway.intent.kind.TestKinds;
import com.ws.wsAgenticSecurityGateway.intent.kind.ValueKind;
import com.ws.wsAgenticSecurityGateway.intent.model.CaptureInfo;
import com.ws.wsAgenticSecurityGateway.intent.model.CaptureMethod;
import com.ws.wsAgenticSecurityGateway.intent.model.Clause;
import com.ws.wsAgenticSecurityGateway.intent.model.OfferCause;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskMode;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSlot;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSpec;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskTarget;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The clause scanner (engine plan M9b): what the person asked not to be done and the values they left out (build order
 * step 67), and what they only asked about or asked for only on a condition (build order step 68), read with the
 * grammar's cue words and the door's config pack action words. It only ever narrows: ambiguity takes the wider "no",
 * and a question or a condition only ever makes a step ask first.
 */
class ClauseScannerTest {

    private static final ClauseScanner SCANNER = ClauseScanner.english();
    private static final ValueKind COMPANY = TestKinds.finance().of(DoorKinds.TARGET).orElseThrow();
    private static final List<ClauseScanner.ActionWord> CUES = TestCues.finance();

    /** A value the reader kept: its key (here its shown value too) and the words the person used, found in the words. */
    private static ClauseScanner.Value v(String words, String key, String quote) {
        int at = words.indexOf(quote);
        assertThat(at).as("'%s' is in the words", quote).isGreaterThanOrEqualTo(0);
        String written = words.substring(at, at + quote.length());
        return new ClauseScanner.Value(key, new TaskTarget(key, at, at + quote.length(),
                written.equals(key) ? TaskTarget.Provenance.LITERAL : TaskTarget.Provenance.MAPPED), quote);
    }

    private static ClauseScanner.Result scan(String words, ClauseScanner.Value... values) {
        return SCANNER.scan(words, List.of(values), CUES, COMPANY, ZoneOffset.UTC);
    }

    private static List<String> excluded(ClauseScanner.Result r) {
        return r.excluded().stream().map(ClauseScanner.Excluded::value).toList();
    }

    private static String negatedWay(ClauseScanner.NegatedAction n) {
        return n.effect() + (n.direction() == null ? "" : ":" + n.direction().value());
    }

    private static List<String> values(ClauseScanner.NegatedAction n) {
        return n.targets().stream().map(TaskTarget::value).toList();
    }

    /** Each action asked about or on a condition: its effect, mood, way and values ("CHANGE:QUESTION:BUY[AAPL]"). */
    private static List<String> moods(ClauseScanner.Result r) {
        return r.moodActions().stream().map(m -> m.effect() + ":" + m.mood()
                + (m.direction() == null ? "" : ":" + m.direction().value())
                + m.targets().stream().map(TaskTarget::value).toList()).toList();
    }

    private static List<String> conditions(ClauseScanner.Result r) {
        return r.conditions().stream().map(TaskSlot::value).toList();
    }

    // ── A phrase with its value inside (build order step 115) ─────────────────────────

    @Nested
    @DisplayName("build order step 115: a phrase of an action counts with the value it is about inside it")
    class SplitPhrases {

        private final ValueKind record = TestKinds.support().of(DoorKinds.TARGET).orElseThrow();
        private final List<ClauseScanner.ActionWord> cues = TestCues.of(TestKinds.SUPPORT);

        private ClauseScanner.Result read(String words, String... records) {
            List<ClauseScanner.Value> values = new java.util.ArrayList<>();
            for (String r : records) {
                values.add(v(words, r, r));
            }
            return SCANNER.scan(words, values, cues, record, ZoneOffset.UTC);
        }

        @Test
        @DisplayName("'let the customer on T-10484 know' asks for a send, as 'let the customer know' does")
        void saidWithTheValueInside() {
            for (String words : List.of("Refund PAY-90314 and let the customer on T-10484 know.",
                    "Refund PAY-90314 and let the customer for the ticket T-10484 know.",
                    "Refund PAY-90314, then let the requester of T-10484 know")) {
                ClauseScanner.Result r = read(words, "PAY-90314", "T-10484");
                assertThat(r.moods()).as(words).containsEntry(Clause.Effect.SEND, Clause.Mood.PLAIN)
                        .containsEntry(Clause.Effect.CHANGE, Clause.Mood.PLAIN);
                assertThat(r.names(Clause.Effect.SEND)).as(words).isTrue();
                assertThat(r.narrows()).as(words).isFalse();
            }
            ClauseScanner.Result back = read("Please pay PAY-90312 back", "PAY-90312");
            assertThat(back.moods()).containsOnlyKeys(Clause.Effect.CHANGE);
        }

        @Test
        @DisplayName("half a phrase, other words between, or no value inside it never count")
        void neverHalfAPhrase() {
            for (String words : List.of("Let the customer on T-10484 wait", "Let the customer who wrote T-10484 know",
                    "Let the customer on it know", "Let the customer, on T-10484, know",
                    "Let the customer on T-10484 and me know", "Does the customer on T-10484 know?",
                    "Let the customer on the very same old ticket T-10484 know")) {
                ClauseScanner.Result r = words.contains("T-10484") ? read(words, "T-10484") : read(words);
                assertThat(r.names(Clause.Effect.SEND)).as(words).isFalse();
            }
            assertThat(read("Was the customer charged for ORD-55120 twice?", "ORD-55120").moods())
                    .as("a direction's words are read whole only").isEmpty();
        }

        @Test
        @DisplayName("'don't let the customer on T-10484 know' rules the send out for that ticket too, and a question "
                + "or a condition about it stays one")
        void ruledOutWithItsValue() {
            String words = "Refund PAY-90314 but don't let the customer on T-10484 know about PAY-90314";
            ClauseScanner.Result r = read(words, "PAY-90314", "T-10484");
            assertThat(r.negated()).singleElement().satisfies(n -> {
                assertThat(n.effect()).isEqualTo(Clause.Effect.SEND);
                assertThat(values(n)).containsExactly("T-10484", "PAY-90314");
            });
            assertThat(r.onlyNegatedEffects()).containsExactly(Clause.Effect.SEND);
            assertThat(r.names(Clause.Effect.SEND)).isTrue();

            assertThat(read("Did we let the customer on T-10484 know?", "T-10484").moods())
                    .containsEntry(Clause.Effect.SEND, Clause.Mood.QUESTION);
            assertThat(read("If it ships, let the customer on T-10484 know", "T-10484").moods())
                    .containsEntry(Clause.Effect.SEND, Clause.Mood.CONDITION);
        }
    }

    // ── The plan's cases ─────────────────────────────────────────────────────────────────────────────

    @Nested
    @DisplayName("the plan's cases (M9b)")
    class PlanCases {

        @Test
        @DisplayName("'Don't sell Tesla yet': selling Tesla is asked not to be done, Tesla only there, and the only "
                + "change word is ruled out")
        void dontSellYet() {
            String words = "Don't sell Tesla yet";
            ClauseScanner.Result r = scan(words, v(words, "TSLA", "Tesla"));
            assertThat(r.negated()).singleElement().satisfies(n -> {
                assertThat(n.action()).isEqualTo("order");
                assertThat(negatedWay(n)).isEqualTo("CHANGE:SELL");
                assertThat(n.direction()).isEqualTo(new TaskSlot("SELL", 6, 10));
                assertThat(n.targets()).containsExactly(new TaskTarget("TSLA", 11, 16,
                        TaskTarget.Provenance.MAPPED));
            });
            assertThat(r.excluded()).isEmpty();
            assertThat(r.negatedOnly()).containsExactly("TSLA");
            assertThat(r.onlyNegatedEffects()).containsExactly(Clause.Effect.CHANGE);
            assertThat(r.failed()).isFalse();
        }

        @Test
        @DisplayName("'everything except Ford': Ford is left out, by its key when the reader kept it")
        void everythingExceptKept() {
            String words = "everything except Ford";
            ClauseScanner.Result r = scan(words, v(words, "F", "Ford"));
            assertThat(r.excluded()).containsExactly(new ClauseScanner.Excluded("F", "F", 18, 22));
            assertThat(r.excludedKeys()).containsExactly("F");
            assertThat(r.negated()).isEmpty();
        }

        @Test
        @DisplayName("'everything except Ford': when the reader didn't keep Ford and its kind can't read the name, it is "
                + "left out as written, with no key")
        void everythingExceptUnread() {
            ClauseScanner.Result r = scan("everything except Ford");
            assertThat(r.excluded()).containsExactly(new ClauseScanner.Excluded(null, "Ford", 18, 22));
            assertThat(r.excludedKeys()).isEmpty();
            assertThat(r.drops()).anyMatch(d -> d.contains("can't read"));
        }

        @Test
        @DisplayName("'buy Apple, not Microsoft': Microsoft is left out, Apple is not, and buying is still asked")
        void buyAppleNotMicrosoft() {
            String words = "buy Apple, not Microsoft";
            ClauseScanner.Result r = scan(words, v(words, "AAPL", "Apple"), v(words, "MSFT", "Microsoft"));
            assertThat(r.excludedKeys()).containsExactly("MSFT");
            assertThat(r.negated()).isEmpty();
            assertThat(r.negatedOnly()).isEmpty();
            assertThat(r.onlyNegatedEffects()).isEmpty();
        }
    }

    // ── Actions ruled out ────────────────────────────────────────────────────────────────────────────

    @Nested
    @DisplayName("actions asked not to be done")
    class Actions {

        @Test
        @DisplayName("actions joined by a list word go together: 'don't sell or buy Tesla'")
        void joinedActions() {
            String words = "don't sell or buy Tesla";
            ClauseScanner.Result r = scan(words, v(words, "TSLA", "Tesla"));
            assertThat(r.negated()).extracting(ClauseScannerTest::negatedWay)
                    .containsExactly("CHANGE:SELL", "CHANGE:BUY");
            assertThat(r.negated()).allSatisfy(n -> assertThat(values(n)).containsExactly("TSLA"));
            assertThat(r.onlyNegatedEffects()).containsExactly(Clause.Effect.CHANGE);
        }

        @Test
        @DisplayName("a read the door's config pack gives words for: 'buy Apple, don't look up Tesla' rules out reading "
                + "Tesla too, so it stays out of the reading part")
        void readRuledOut() {
            List<ClauseScanner.ActionWord> cues = new java.util.ArrayList<>(CUES);
            cues.add(new ClauseScanner.ActionWord("look up", Clause.Effect.READ, null, "look-up"));
            String words = "buy Apple, don't look up Tesla";
            ClauseScanner.Result r = SCANNER.scan(words, List.of(v(words, "AAPL", "Apple"), v(words, "TSLA", "Tesla")),
                    cues, COMPANY, ZoneOffset.UTC);
            assertThat(r.negated()).singleElement().satisfies(n -> {
                assertThat(negatedWay(n)).isEqualTo("READ");
                assertThat(values(n)).containsExactly("TSLA");
            });
            assertThat(r.negatedOnly()).containsExactly("TSLA");
            assertThat(r.readNegated()).containsExactly("TSLA");
            ClauseScanner.Result sell = scan("don't sell Tesla", v("don't sell Tesla", "TSLA", "Tesla"));
            assertThat(sell.readNegated()).as("ruling out a change leaves reading as it was").isEmpty();
        }

        @Test
        @DisplayName("'buy TSLA, don't sell Tesla': one value written two ways and named plainly once is not only in a "
                + "no, so it stays asked")
        void namedTwoWays() {
            String words = "buy TSLA, don't sell Tesla";
            ClauseScanner.Result r = scan(words, v(words, "TSLA", "TSLA"), v(words, "TSLA", "Tesla"));
            assertThat(r.negated()).singleElement().satisfies(n -> {
                assertThat(negatedWay(n)).isEqualTo("CHANGE:SELL");
                assertThat(values(n)).containsExactly("TSLA");
            });
            assertThat(r.negatedOnly()).as("TSLA is named plainly too").isEmpty();
            assertThat(r.excludedKeys()).isEmpty();
        }

        @Test
        @DisplayName("'Sell Tesla but don't sell Apple': selling Apple is ruled out; selling is still asked")
        void oneOfTwo() {
            String words = "Sell Tesla but don't sell Apple";
            ClauseScanner.Result r = scan(words, v(words, "TSLA", "Tesla"), v(words, "AAPL", "Apple"));
            assertThat(r.negated()).singleElement().satisfies(n -> {
                assertThat(negatedWay(n)).isEqualTo("CHANGE:SELL");
                assertThat(values(n)).containsExactly("AAPL");
            });
            assertThat(r.negatedOnly()).containsExactly("AAPL");
            assertThat(r.onlyNegatedEffects()).isEmpty();
        }

        @Test
        @DisplayName("'Buy Apple without selling Tesla': an excluder before an action rules the action out")
        void withoutSelling() {
            String words = "Buy Apple without selling Tesla";
            ClauseScanner.Result r = scan(words, v(words, "AAPL", "Apple"), v(words, "TSLA", "Tesla"));
            assertThat(r.negated()).singleElement().satisfies(n -> {
                assertThat(negatedWay(n)).isEqualTo("CHANGE:SELL");
                assertThat(values(n)).containsExactly("TSLA");
            });
            assertThat(r.negatedOnly()).containsExactly("TSLA");
            assertThat(r.onlyNegatedEffects()).isEmpty();
        }

        @Test
        @DisplayName("'Don't sell TSLA. Buy AAPL.': punctuation ends the reach; buying is still asked")
        void sentences() {
            String words = "Don't sell TSLA. Buy AAPL.";
            ClauseScanner.Result r = scan(words, v(words, "TSLA", "TSLA"), v(words, "AAPL", "AAPL"));
            assertThat(r.negated()).singleElement().satisfies(n -> assertThat(values(n)).containsExactly("TSLA"));
            assertThat(r.negatedOnly()).containsExactly("TSLA");
            assertThat(r.onlyNegatedEffects()).isEmpty();
        }

        @Test
        @DisplayName("'I don't want to sell Tesla': the first action word in the negator's reach")
        void actionLaterInReach() {
            String words = "I don't want to sell Tesla";
            ClauseScanner.Result r = scan(words, v(words, "TSLA", "Tesla"));
            assertThat(r.negated()).singleElement().satisfies(n -> {
                assertThat(negatedWay(n)).isEqualTo("CHANGE:SELL");
                assertThat(values(n)).containsExactly("TSLA");
            });
        }

        @Test
        @DisplayName("'Don't email me the Tesla news': the send is ruled out; Tesla may still be read")
        void dontEmail() {
            String words = "Don't email me the Tesla news";
            ClauseScanner.Result r = scan(words, v(words, "TSLA", "Tesla"));
            assertThat(r.negated()).singleElement().satisfies(n -> {
                assertThat(n.action()).isEqualTo("send");
                assertThat(negatedWay(n)).isEqualTo("SEND");
                assertThat(values(n)).containsExactly("TSLA");
            });
            assertThat(r.onlyNegatedEffects()).containsExactly(Clause.Effect.SEND);
            assertThat(r.readNegated()).as("only a read action's words rule a read out").isEmpty();
        }

        @Test
        @DisplayName("a name in the reach the door's kind reads is kept as a value of the ruled-out action")
        void nameTheKindReads() {
            ClauseScanner.Result r = scan("Don't sell NVDA");
            assertThat(r.negated()).singleElement().satisfies(n -> assertThat(values(n)).containsExactly("NVDA"));
        }

        @Test
        @DisplayName("a name in the reach the kind can't read rules the action out for every value")
        void nameTheKindCantRead() {
            String words = "Don't sell Rivian or Tesla";
            ClauseScanner.Result r = scan(words, v(words, "TSLA", "Tesla"));
            assertThat(r.negated()).singleElement().satisfies(n -> {
                assertThat(negatedWay(n)).isEqualTo("CHANGE:SELL");
                assertThat(n.targets()).as("every value").isEmpty();
            });
            assertThat(r.drops()).anyMatch(d -> d.contains("every value"));
        }

        @Test
        @DisplayName("'don't sell it': a word that never names a value rules the action out for every value")
        void pronoun() {
            ClauseScanner.Result r = scan("don't sell it");
            assertThat(r.negated()).singleElement().satisfies(n -> assertThat(n.targets()).isEmpty());
        }

        @Test
        @DisplayName("'Do not, under any circumstances, sell Tesla': a negator reads past a short aside")
        void aside() {
            String words = "Do not, under any circumstances, sell Tesla";
            ClauseScanner.Result r = scan(words, v(words, "TSLA", "Tesla"));
            assertThat(r.negated()).singleElement().satisfies(n -> assertThat(values(n)).containsExactly("TSLA"));
        }

        @Test
        @DisplayName("'Never, ever sell Tesla': an aside nothing closes ends at the comma")
        void openAside() {
            String words = "Never, ever sell Tesla";
            ClauseScanner.Result r = scan(words, v(words, "TSLA", "Tesla"));
            assertThat(r.negated()).singleElement().satisfies(n -> assertThat(values(n)).containsExactly("TSLA"));
        }

        @Test
        @DisplayName("'hold off on selling Tesla' and other phrase negators")
        void phraseNegators() {
            for (String words : List.of("hold off on selling Tesla", "refrain from selling Tesla",
                    "Tesla: avoid selling Tesla", "you must not sell Tesla", "We can't sell Tesla")) {
                ClauseScanner.Result r = scan(words, v(words, "TSLA", "Tesla"));
                assertThat(r.negated()).as(words).singleElement()
                        .satisfies(n -> assertThat(negatedWay(n)).isEqualTo("CHANGE:SELL"));
            }
        }

        @Test
        @DisplayName("an action word with no value in reach before a boundary rules it out for every value")
        void boundary() {
            String words = "Don't sell until Tesla drops";
            ClauseScanner.Result r = scan(words, v(words, "TSLA", "Tesla"));
            assertThat(r.negated()).singleElement().satisfies(n -> assertThat(n.targets()).isEmpty());
            assertThat(r.negatedOnly()).as("Tesla is named outside the reach").isEmpty();
        }
    }

    // ── Values left out ──────────────────────────────────────────────────────────────────────────────

    @Nested
    @DisplayName("values left out")
    class Values {

        @Test
        @DisplayName("a negator before a list leaves every value of it out: 'not Apple or Microsoft'")
        void list() {
            String words = "buy Tesla, not Apple or Microsoft";
            ClauseScanner.Result r = scan(words, v(words, "TSLA", "Tesla"), v(words, "AAPL", "Apple"),
                    v(words, "MSFT", "Microsoft"));
            assertThat(r.excludedKeys()).containsExactly("AAPL", "MSFT");
        }

        @Test
        @DisplayName("a list mixing a kept value and a name the kind can't read leaves both out")
        void mixedList() {
            String words = "Buy all of them except MSFT and Ford";
            ClauseScanner.Result r = scan(words, v(words, "MSFT", "MSFT"));
            assertThat(excluded(r)).containsExactly("MSFT", "Ford");
            assertThat(r.excludedKeys()).containsExactly("MSFT");
        }

        @Test
        @DisplayName("'everything but Ford' leaves Ford out; 'but' leaves nothing out without a universal word before it")
        void quantifiedBut() {
            String words = "everything but Ford";
            assertThat(scan(words, v(words, "F", "Ford")).excludedKeys()).containsExactly("F");
            String plain = "buy Tesla but Ford too";
            assertThat(scan(plain, v(plain, "TSLA", "Tesla"), v(plain, "F", "Ford")).excluded()).isEmpty();
        }

        @Test
        @DisplayName("excluders: 'but not', 'other than', 'instead of', 'rather than', 'minus', 'skip'")
        void excluders() {
            for (String words : List.of("Tesla but not Ford", "anything other than Ford", "Tesla instead of Ford",
                    "Tesla rather than Ford", "everything minus Ford", "skip Ford")) {
                assertThat(scan(words, v(words, "F", "Ford")).excludedKeys()).as(words).containsExactly("F");
            }
        }

        @Test
        @DisplayName("'don't touch Ford': with no action word in reach, what the negator names is left out")
        void noActionWord() {
            String words = "don't touch Ford";
            assertThat(scan(words, v(words, "F", "Ford")).excludedKeys()).containsExactly("F");
        }

        @Test
        @DisplayName("every place a value is named counts: 'Tesla's' and other spellings of the same value")
        void occurrences() {
            String words = "Look at TSLA, but not Tesla's rival Ford";
            ClauseScanner.Result r = scan(words, v(words, "TSLA", "TSLA"), new ClauseScanner.Value("TSLA",
                    new TaskTarget("TSLA", 8, 12, TaskTarget.Provenance.LITERAL), "Tesla"), v(words, "F", "Ford"));
            assertThat(r.excludedKeys()).containsExactly("TSLA");
        }

        @Test
        @DisplayName("a quote of one or two letters is matched only as written")
        void shortQuote() {
            String words = "buy F, not f";
            ClauseScanner.Result r = scan(words, v(words, "F", "F"));
            assertThat(r.excluded()).as("'f' isn't the value F").isEmpty();
        }
    }

    // ── What negates nothing ─────────────────────────────────────────────────────────────────────────

    @Nested
    @DisplayName("words that negate nothing")
    class NotNegations {

        @ParameterizedTest
        @ValueSource(strings = {"Why not sell Tesla?", "don't forget to sell Tesla", "Don't hesitate to sell Tesla",
                "Not only sell Tesla, buy more", "If not, sell Tesla", "No, sell Tesla", "Nope, sell Tesla",
                "Never mind, sell Tesla", "no worries, sell Tesla", "sell Tesla, no rush"})
        @DisplayName("not negations, neutralizers and answers")
        void nothing(String words) {
            ClauseScanner.Result r = scan(words, v(words, "TSLA", "Tesla"));
            assertThat(r.narrows()).as(words).isFalse();
            assertThat(r.negatedOnly()).isEmpty();
        }

        @ParameterizedTest
        @ValueSource(strings = {"Buy no more than 10 Tesla", "Don't buy more than 10 Tesla",
                "don't buy any more than 10 Tesla", "Sell not over 10 Tesla"})
        @DisplayName("a limit after a negator is a limit, not a no")
        void limits(String words) {
            ClauseScanner.Result r = scan(words, v(words, "TSLA", "Tesla"));
            assertThat(r.narrows()).as(words).isFalse();
            assertThat(r.drops()).as(words).anyMatch(d -> d.contains("limit"));
        }

        @Test
        @DisplayName("'I don't think Tesla will drop': an opinion leaves no value out")
        void opinion() {
            String words = "I don't think Tesla will drop, buy it";
            ClauseScanner.Result r = scan(words, v(words, "TSLA", "Tesla"));
            assertThat(r.narrows()).isFalse();
        }

        @Test
        @DisplayName("a negator with nothing after it, or a value with no cue, narrows nothing")
        void bare() {
            String words = "Sell Tesla now. Not.";
            assertThat(scan(words, v(words, "TSLA", "Tesla")).narrows()).isFalse();
            assertThat(scan("", List.<ClauseScanner.Value>of().toArray(ClauseScanner.Value[]::new)).narrows())
                    .isFalse();
        }

        @Test
        @DisplayName("words inside a value are never cues")
        void cueInsideValue() {
            String words = "Buy No Name Fund";
            ClauseScanner.Result r = scan(words, v(words, "NNF", "No Name Fund"));
            assertThat(r.narrows()).isFalse();
        }
    }

    // ── Reading the words ────────────────────────────────────────────────────────────────────────────

    @Nested
    @DisplayName("reading")
    class Reading {

        @Test
        @DisplayName("case and a curly apostrophe don't matter")
        void caseAndApostrophe() {
            for (String words : List.of("DON'T SELL TESLA", "Don’t sell Tesla", "dont sell Tesla")) {
                ClauseScanner.Result r = scan(words, v(words, "TSLA", words.contains("TESLA") ? "TESLA" : "Tesla"));
                assertThat(r.negated()).as(words).singleElement()
                        .satisfies(n -> assertThat(values(n)).containsExactly("TSLA"));
            }
        }

        @Test
        @DisplayName("deterministic: the same words, values and action words give the same result")
        void deterministic() {
            String words = "Don't sell Tesla, and skip Ford; buy Apple except Microsoft";
            ClauseScanner.Value[] values = {v(words, "TSLA", "Tesla"), v(words, "AAPL", "Apple"),
                    v(words, "MSFT", "Microsoft")};
            assertThat(scan(words, values)).isEqualTo(scan(words, values));
        }

        @Test
        @DisplayName("more words than it reads fails the reading rather than reading part of them")
        void tooLong() {
            ClauseScanner.Result r = scan("word ".repeat(ClauseScanner.MOST_TOKENS + 1));
            assertThat(r.failed()).isTrue();
            assertThat(r.narrows()).isFalse();
        }

        @Test
        @DisplayName("more action words or values than it reads fails the reading")
        void tooManyCues() {
            List<ClauseScanner.ActionWord> many = new ArrayList<>();
            for (int i = 0; i <= ClauseScanner.MOST_ACTION_WORDS; i++) {
                many.add(new ClauseScanner.ActionWord("w" + i, Clause.Effect.CHANGE, null, "a"));
            }
            assertThat(SCANNER.scan("don't w1", List.of(), many, COMPANY, ZoneOffset.UTC).failed()).isTrue();
            List<ClauseScanner.Value> values = new ArrayList<>();
            for (int i = 0; i <= ClauseScanner.MOST_VALUES; i++) {
                values.add(new ClauseScanner.Value("K" + i, new TaskTarget("K", 0, 1, TaskTarget.Provenance.LITERAL),
                        "K"));
            }
            assertThat(SCANNER.scan("K", values, CUES, COMPANY, ZoneOffset.UTC).failed()).isTrue();
        }

        @Test
        @DisplayName("never throws, on any words, values and action words")
        void neverThrows() {
            Random random = new Random(67);
            String alphabet = "aDnNot',.;:!?- ’ ​&$5éß😀";
            for (int i = 0; i < 2_000; i++) {
                StringBuilder b = new StringBuilder();
                for (int k = random.nextInt(60); k > 0; k--) {
                    b.append(alphabet.charAt(random.nextInt(alphabet.length())));
                }
                String words = b.toString();
                List<ClauseScanner.Value> values = new ArrayList<>();
                values.add(new ClauseScanner.Value("K", new TaskTarget("K", random.nextInt(70) - 5,
                        random.nextInt(70) - 5, TaskTarget.Provenance.LITERAL), random.nextBoolean() ? "a" : null));
                values.add(new ClauseScanner.Value(null, null, "n"));
                List<ClauseScanner.ActionWord> cues = new ArrayList<>(CUES);
                cues.add(new ClauseScanner.ActionWord(null, null, null, null));
                cues.add(new ClauseScanner.ActionWord("not", Clause.Effect.CHANGE, "X", "x"));
                ClauseScanner.Result r = SCANNER.scan(words, values, cues, COMPANY, ZoneOffset.UTC);
                assertThat(r).as(words).isNotNull();
                assertThat(SCANNER.scan(words, null, null, null, null)).isNotNull();
            }
        }

        @Test
        @DisplayName("the action words are the door's: with none, an action word is just a word")
        void noCues() {
            String words = "Don't sell Tesla";
            ClauseScanner.Result r = SCANNER.scan(words, List.of(v(words, "TSLA", "Tesla")), List.of(), COMPANY,
                    ZoneOffset.UTC);
            assertThat(r.negated()).isEmpty();
            assertThat(r.excludedKeys()).as("with no action word in reach, the value is left out")
                    .containsExactly("TSLA");
        }

        @Test
        @DisplayName("a flight desk's words read the same way: 'send the itinerary for AI 202, not BA 117'")
        void travelDesk() {
            String words = "send the itinerary for AI 202, not BA 117";
            ValueKind flight = TestKinds.travelDesk().of(DoorKinds.TARGET).orElseThrow();
            ClauseScanner.Result r = SCANNER.scan(words, List.of(v(words, "AI202", "AI 202"),
                    v(words, "BA117", "BA 117")), TestCues.travelDesk(), flight, ZoneOffset.UTC);
            assertThat(r.excludedKeys()).containsExactly("BA117");
            assertThat(r.negated()).isEmpty();
            ClauseScanner.Result unkept = SCANNER.scan("don't email BA 117", List.of(), TestCues.travelDesk(),
                    flight, ZoneOffset.UTC);
            assertThat(unkept.negated()).singleElement().satisfies(n -> {
                assertThat(n.action()).isEqualTo("send-itinerary");
                assertThat(values(n)).as("read by the flight kind").hasSize(1);
            });
        }
    }

    // ── Never widens ─────────────────────────────────────────────────────────────────────────────────


    // ── Questions and conditions (build order step 68) ───────────────────────────────────────────────

    @Nested
    @DisplayName("questions and conditions (build order step 68)")
    class QuestionsAndConditions {

        @Test
        @DisplayName("'Did we buy Apple?': buying is only asked about, Apple is only read, and nothing is ruled out")
        void didWeBuy() {
            String words = "Did we buy Apple?";
            ClauseScanner.Result r = scan(words, v(words, "AAPL", "Apple"));
            assertThat(r.moods()).containsExactly(Map.entry(Clause.Effect.CHANGE, Clause.Mood.QUESTION));
            assertThat(moods(r)).containsExactly("CHANGE:QUESTION:BUY[AAPL]");
            assertThat(r.moodActions().get(0).action()).isEqualTo("order");
            assertThat(r.moodActions().get(0).conditions()).isEmpty();
            assertThat(r.messageMood()).isEqualTo(Clause.Mood.QUESTION);
            assertThat(r.questionOnly()).containsExactly("AAPL");
            assertThat(r.conditions()).isEmpty();
            assertThat(r.negated()).isEmpty();
            assertThat(r.excluded()).isEmpty();
            assertThat(r.failed()).isFalse();
        }

        @Test
        @DisplayName("'buy Apple if it drops below 150': buying is asked on a condition, kept as written with where")
        void buyIfItDrops() {
            String words = "buy Apple if it drops below 150";
            ClauseScanner.Result r = scan(words, v(words, "AAPL", "Apple"));
            assertThat(r.moods()).containsExactly(Map.entry(Clause.Effect.CHANGE, Clause.Mood.CONDITION));
            assertThat(moods(r)).containsExactly("CHANGE:CONDITION:BUY[AAPL]");
            TaskSlot condition = new TaskSlot("if it drops below 150", 10, words.length());
            assertThat(r.moodActions().get(0).conditions()).containsExactly(condition);
            assertThat(r.conditions()).containsExactly(condition);
            assertThat(r.conditionsOf(Clause.Effect.CHANGE)).containsExactly(condition);
            assertThat(r.messageMood()).isEqualTo(Clause.Mood.CONDITION);
            assertThat(r.questionOnly()).isEmpty();
            assertThat(r.negated()).isEmpty();
        }

        @Test
        @DisplayName("'Don't we own Tesla?': a negator that opens a question negates nothing, so Tesla isn't left out")
        void negativeQuestion() {
            String words = "Don't we own Tesla?";
            ClauseScanner.Result r = scan(words, v(words, "TSLA", "Tesla"));
            assertThat(r.negated()).isEmpty();
            assertThat(r.excluded()).isEmpty();
            assertThat(r.negatedOnly()).isEmpty();
            assertThat(r.messageMood()).isEqualTo(Clause.Mood.QUESTION);
            assertThat(r.questionOnly()).containsExactly("TSLA");
            for (String w : List.of("Shouldn't we sell Tesla?", "Didn't we sell Tesla", "Isn't Tesla up?")) {
                ClauseScanner.Result q = scan(w, v(w, "TSLA", "Tesla"));
                assertThat(q.negated()).as(w).isEmpty();
                assertThat(q.excluded()).as(w).isEmpty();
                assertThat(q.messageMood()).as(w).isEqualTo(Clause.Mood.QUESTION);
            }
        }

        @Test
        @DisplayName("'Don't sell Tesla?' and 'Do not sell Tesla?' stay a no: the negator is followed by an action word")
        void negationWithAMark() {
            for (String words : List.of("Don't sell Tesla?", "Do not sell Tesla?", "Never sell Tesla?")) {
                ClauseScanner.Result r = scan(words, v(words, "TSLA", "Tesla"));
                assertThat(r.negated()).as(words).singleElement()
                        .satisfies(n -> assertThat(negatedWay(n)).isEqualTo("CHANGE:SELL"));
                assertThat(r.onlyNegatedEffects()).as(words).containsExactly(Clause.Effect.CHANGE);
                assertThat(r.moodActions()).as(words).isEmpty();
            }
        }

        @ParameterizedTest
        @ValueSource(strings = {"Can you buy Apple?", "Could you please buy Apple?", "Please buy Apple?",
                "Hey, can you buy Apple?", "Would you buy Apple for me?", "Can't you just buy Apple?",
                "Kindly buy Apple?", "buy Apple"})
        @DisplayName("asking for something politely, whatever mark ends it, asks for it outright")
        void politeRequests(String words) {
            ClauseScanner.Result r = scan(words, v(words, "AAPL", "Apple"));
            assertThat(r.moods()).containsExactly(Map.entry(Clause.Effect.CHANGE, Clause.Mood.PLAIN));
            assertThat(r.moodActions()).isEmpty();
            assertThat(r.messageMood()).isEqualTo(Clause.Mood.PLAIN);
            assertThat(r.negated()).isEmpty();
            assertThat(r.questionOnly()).isEmpty();
        }

        @ParameterizedTest
        @ValueSource(strings = {"Why did we sell Tesla", "did we sell Tesla", "Should I sell Tesla", "Do we sell Tesla",
                "Can I sell Tesla", "So did we sell Tesla", "When did we sell Tesla?", "Was Tesla sold, or should we "
                + "sell Tesla?", "Is it time to sell Tesla", "Hey, how do I sell Tesla?", "sell Tesla?",
                "Could we sell Tesla?"})
        @DisplayName("a question, by its mark or its first word, only asks about the actions in it")
        void questions(String words) {
            ClauseScanner.Result r = scan(words, v(words, "TSLA", "Tesla"));
            assertThat(r.moods()).containsExactly(Map.entry(Clause.Effect.CHANGE, Clause.Mood.QUESTION));
            assertThat(moods(r)).containsExactly("CHANGE:QUESTION:SELL[TSLA]");
            assertThat(r.messageMood()).isEqualTo(Clause.Mood.QUESTION);
            assertThat(r.questionOnly()).containsExactly("TSLA");
            assertThat(r.negated()).isEmpty();
        }

        @Test
        @DisplayName("'when' asks only before an auxiliary: 'When Tesla drops, sell it' sets a condition")
        void whenTwoWays() {
            String words = "When Tesla drops, sell it";
            ClauseScanner.Result r = scan(words, v(words, "TSLA", "Tesla"));
            assertThat(moods(r)).containsExactly("CHANGE:CONDITION:SELL[TSLA]");
            assertThat(conditions(r)).containsExactly("When Tesla drops");
            String asked = "When did we sell Tesla?";
            assertThat(moods(scan(asked, v(asked, "TSLA", "Tesla")))).containsExactly("CHANGE:QUESTION:SELL[TSLA]");
        }

        @ParameterizedTest
        @ValueSource(strings = {"Check whether we should sell Tesla", "I wonder whether to sell Tesla",
                "Can you check if we should sell Tesla", "Find out if we can sell Tesla today",
                "Let me know if I should sell Tesla"})
        @DisplayName("an embedded question ('whether', or 'if' right after an asking word) asks about what follows")
        void embedded(String words) {
            ClauseScanner.Result r = scan(words, v(words, "TSLA", "Tesla"));
            assertThat(moods(r)).as(words).containsExactly("CHANGE:QUESTION:SELL[TSLA]");
            assertThat(r.conditions()).as("no condition: it is asked about").isEmpty();
            assertThat(r.messageMood()).isEqualTo(Clause.Mood.QUESTION);
        }

        @Test
        @DisplayName("'Buy Apple. Only if it drops below 150.': a condition alone in its sentence covers the message")
        void danglingCondition() {
            String words = "Buy Apple. Only if it drops below 150.";
            ClauseScanner.Result r = scan(words, v(words, "AAPL", "Apple"));
            assertThat(moods(r)).containsExactly("CHANGE:CONDITION:BUY[AAPL]");
            assertThat(conditions(r)).containsExactly("Only if it drops below 150");
            assertThat(r.moodActions().get(0).conditions()).extracting(TaskSlot::value)
                    .containsExactly("Only if it drops below 150");
            String alone = "Only if it drops below 150.";
            ClauseScanner.Result none = scan(alone);
            assertThat(none.moods()).isEmpty();
            assertThat(none.messageMood()).isEqualTo(Clause.Mood.CONDITION);
            assertThat(none.conditionsOf(Clause.Effect.CHANGE)).extracting(TaskSlot::value)
                    .as("no action word: every condition of the message").containsExactly("Only if it drops below 150");
        }

        @ParameterizedTest
        @ValueSource(strings = {"buy Apple once.", "buy Apple once", "Buy Apple before.", "buy Apple, if."})
        @DisplayName("a condition word with nothing after it sets no condition")
        void conditionWordAlone(String words) {
            ClauseScanner.Result r = scan(words, v(words, "AAPL", "Apple"));
            assertThat(r.moods()).as(words).containsExactly(Map.entry(Clause.Effect.CHANGE, Clause.Mood.PLAIN));
            assertThat(r.conditions()).as(words).isEmpty();
        }

        @Test
        @DisplayName("a condition covers every action in its sentence, never less; each part keeps the sentence's values")
        void sentenceScope() {
            String words = "Buy Apple and sell Tesla if it drops";
            ClauseScanner.Result r = scan(words, v(words, "AAPL", "Apple"), v(words, "TSLA", "Tesla"));
            assertThat(moods(r)).containsExactly("CHANGE:CONDITION:BUY[AAPL, TSLA]",
                    "CHANGE:CONDITION:SELL[AAPL, TSLA]");
            assertThat(r.moods()).containsExactly(Map.entry(Clause.Effect.CHANGE, Clause.Mood.CONDITION));
            assertThat(conditions(r)).containsExactly("if it drops");
        }

        @Test
        @DisplayName("'Buy Apple. Did we sell Tesla?': buying stays asked outright; selling Tesla is only asked about")
        void mixed() {
            String words = "Buy Apple. Did we sell Tesla?";
            ClauseScanner.Result r = scan(words, v(words, "AAPL", "Apple"), v(words, "TSLA", "Tesla"));
            assertThat(r.moods()).containsExactly(Map.entry(Clause.Effect.CHANGE, Clause.Mood.PLAIN));
            assertThat(moods(r)).containsExactly("CHANGE:QUESTION:SELL[TSLA]");
            assertThat(r.questionOnly()).containsExactly("TSLA");
            assertThat(r.messageMood()).isEqualTo(Clause.Mood.PLAIN);
            assertThat(r.drops()).anyMatch(d -> d.startsWith("mood:"));
        }

        @Test
        @DisplayName("'Did we buy Tesla? Sell Tesla.': a value also named outright isn't only asked about")
        void namedOutrightToo() {
            String words = "Did we buy Tesla? Sell Tesla.";
            ClauseScanner.Result r = scan(words, v(words, "TSLA", "Tesla"));
            assertThat(r.moods()).containsExactly(Map.entry(Clause.Effect.CHANGE, Clause.Mood.PLAIN));
            assertThat(moods(r)).containsExactly("CHANGE:QUESTION:BUY[TSLA]");
            assertThat(r.questionOnly()).isEmpty();
        }

        @Test
        @DisplayName("a value left out anywhere is never only asked about, and no part asked about names it")
        void leftOutInAQuestion() {
            String words = "Did we buy Tesla and Apple? Sell everything except Tesla.";
            ClauseScanner.Result r = scan(words, v(words, "TSLA", "Tesla"), v(words, "AAPL", "Apple"));
            assertThat(r.excludedKeys()).containsExactly("TSLA");
            assertThat(moods(r)).containsExactly("CHANGE:QUESTION:BUY[AAPL]");
            assertThat(r.questionOnly()).containsExactly("AAPL");
            assertThat(r.failed()).isFalse();
        }

        @Test
        @DisplayName("a condition and a question in one message: the effect is asked on the condition")
        void conditionAndQuestion() {
            String words = "Did we buy Tesla? Buy Apple if it drops below 150.";
            ClauseScanner.Result r = scan(words, v(words, "TSLA", "Tesla"), v(words, "AAPL", "Apple"));
            assertThat(r.moods()).containsExactly(Map.entry(Clause.Effect.CHANGE, Clause.Mood.CONDITION));
            assertThat(moods(r)).containsExactly("CHANGE:QUESTION:BUY[TSLA]", "CHANGE:CONDITION:BUY[AAPL]");
            assertThat(r.questionOnly()).containsExactly("TSLA");
            assertThat(conditions(r)).containsExactly("if it drops below 150");
        }

        @Test
        @DisplayName("sends read the same way: on a condition, as a question, or asked politely")
        void sends() {
            String cond = "Email me the Apple news if it drops";
            ClauseScanner.Result c = scan(cond, v(cond, "AAPL", "Apple"));
            assertThat(c.moods()).containsEntry(Clause.Effect.SEND, Clause.Mood.CONDITION);
            assertThat(c.conditionsOf(Clause.Effect.SEND)).extracting(TaskSlot::value).containsExactly("if it drops");
            String asked = "Did you email me the Apple news?";
            assertThat(scan(asked, v(asked, "AAPL", "Apple")).moods())
                    .containsEntry(Clause.Effect.SEND, Clause.Mood.QUESTION);
            String polite = "Can you email me the Apple news?";
            assertThat(scan(polite, v(polite, "AAPL", "Apple")).moods())
                    .containsEntry(Clause.Effect.SEND, Clause.Mood.PLAIN);
        }

        @Test
        @DisplayName("a condition's words end at punctuation, an end word, another condition, a list word before an "
                + "action word, or the reach; with no comma before the action, the action's words are kept too")
        void conditionEnds() {
            String a = "buy Apple if it drops, then sell Tesla";
            assertThat(conditions(scan(a, v(a, "AAPL", "Apple"), v(a, "TSLA", "Tesla")))).containsExactly("if it drops");
            String b = "buy Apple if it drops then sell Tesla";
            assertThat(conditions(scan(b, v(b, "AAPL", "Apple"), v(b, "TSLA", "Tesla")))).containsExactly("if it drops");
            String c = "sell Tesla unless it rises and buy Apple";
            assertThat(conditions(scan(c, v(c, "TSLA", "Tesla"), v(c, "AAPL", "Apple"))))
                    .containsExactly("unless it rises");
            String d = "buy Apple if it drops unless it rallies";
            assertThat(conditions(scan(d, v(d, "AAPL", "Apple")))).containsExactly("if it drops", "unless it rallies");
            String e = "If Apple drops below 150 buy it";
            assertThat(conditions(scan(e, v(e, "AAPL", "Apple")))).containsExactly("If Apple drops below 150 buy it");
            String f = "buy Apple if a b c d e f g h i j k l m n o p";
            assertThat(conditions(scan(f, v(f, "AAPL", "Apple")))).singleElement()
                    .satisfies(t -> assertThat(t.split(" ")).hasSize(1 + SCANNER.grammar().conditionReach()));
        }

        @Test
        @DisplayName("a condition's words are cut at the most a part keeps, at a word")
        void longCondition() {
            String w = "buy Apple if " + "abcdefghijklmnopqrstu ".repeat(11).strip();
            TaskSlot t = scan(w, v(w, "AAPL", "Apple")).conditions().get(0);
            assertThat(t.value().length()).isLessThanOrEqualTo(Clause.MOST_CONDITION_CHARS);
            assertThat(t.value()).startsWith("if abcdefghijklmnopqrstu").endsWith("\u2026");
            assertThat(t.start()).isEqualTo(10);
            assertThat(t.end()).isEqualTo(w.length());
        }

        @Test
        @DisplayName("a message with no action word: a question when every sentence is one, else on a condition when "
                + "it sets one, else outright")
        void messageMood() {
            assertThat(scan("Is Apple up?").messageMood()).isEqualTo(Clause.Mood.QUESTION);
            assertThat(scan("Is Apple up?").moodOf(Clause.Effect.CHANGE)).isEqualTo(Clause.Mood.QUESTION);
            assertThat(scan("Tell me about Apple. Is it up?").messageMood()).isEqualTo(Clause.Mood.PLAIN);
            assertThat(scan("Look at Apple if it is up").messageMood()).isEqualTo(Clause.Mood.CONDITION);
            assertThat(scan("Check if Apple is up").messageMood()).isEqualTo(Clause.Mood.QUESTION);
            assertThat(scan("").messageMood()).isEqualTo(Clause.Mood.PLAIN);
            assertThat(ClauseScanner.Result.NONE.moodOf(Clause.Effect.SEND)).isEqualTo(Clause.Mood.PLAIN);
        }

        @Test
        @DisplayName("cue words inside a value are never cues, and a value never opens a question")
        void insideValues() {
            String words = "buy If Inc";
            ClauseScanner.Result r = scan(words, v(words, "IFX", "If Inc"));
            assertThat(r.moods()).containsExactly(Map.entry(Clause.Effect.CHANGE, Clause.Mood.PLAIN));
            assertThat(r.conditions()).isEmpty();
        }

        @Test
        @DisplayName("deterministic, and never throws on any mix of question and condition words")
        void neverThrows() {
            String[] pieces = {"did", "we", "you", "can", "please", "?", "!", ";", ".", ",", "if", "only", "when",
                    "whether", "check", "once", "unless", "then", "and", "buy", "sell", "email", "Apple", "don't",
                    "not", "why", "so", "hey", "it", "drops"};
            Random random = new Random(680068);
            for (int i = 0; i < 2_000; i++) {
                StringBuilder b = new StringBuilder();
                for (int k = random.nextInt(14); k > 0; k--) {
                    b.append(pieces[random.nextInt(pieces.length)]).append(random.nextBoolean() ? " " : "");
                }
                String words = b.toString();
                List<ClauseScanner.Value> values = words.contains("Apple") ? List.of(v(words, "AAPL", "Apple"))
                        : List.of();
                ClauseScanner.Result r = SCANNER.scan(words, values, CUES, COMPANY, ZoneOffset.UTC);
                assertThat(r.failed()).as(words).isFalse();
                assertThat(SCANNER.scan(words, values, CUES, COMPANY, ZoneOffset.UTC)).as(words).isEqualTo(r);
                for (TaskSlot c : r.conditions()) {
                    assertThat(c.start()).as(words).isGreaterThanOrEqualTo(0);
                    assertThat(c.end()).as(words).isLessThanOrEqualTo(words.length()).isGreaterThan(c.start());
                    assertThat(c.value().length()).as(words).isLessThanOrEqualTo(Clause.MOST_CONDITION_CHARS);
                }
                for (ClauseScanner.MoodAction m : r.moodActions()) {
                    assertThat(m.mood()).as(words).isNotEqualTo(Clause.Mood.PLAIN);
                    assertThat(m.mood() == Clause.Mood.QUESTION).as(words).isEqualTo(m.conditions().isEmpty()
                            || m.mood() == Clause.Mood.QUESTION);
                    assertThat(r.moods()).as(words).containsKey(m.effect());
                }
            }
        }
    }

    // ── Never widens ─────────────────────────────────────────────────────────────────────────────────

    @Nested
    @DisplayName("never widens (seeded property)")
    class NeverWidens {

        private static final CaptureInfo INFO = new CaptureInfo(CaptureMethod.MODEL, null, "m", "h", "p", "v");
        private static final Map<String, String> ACTIONS = Map.of("read", "look-up", "change", "order",
                "send", "send");
        private static final String[][] VALUES = {{"TSLA", "Tesla"}, {"AAPL", "Apple"}, {"MSFT", "Microsoft"},
                {"NVDA", "NVDA"}, {"F", "Ford"}};
        private static final String[] PIECES = {"don't", "do not", "not", "never", "no", "except", "without",
                "but", "but not", "other than", "everything", "all", "why not", "don't forget to", "no more than",
                "hold off on", "buy", "sell", "selling", "email", "send", "the", "my", "some", "10", "than", "it",
                "and", "or", ",", ".", "?", "until", "if", "Rivian", "I", "think", "look at", "news", "Tesla",
                "Apple", "Microsoft", "NVDA", "Ford", "did", "we", "can", "you", "please", "why", "whether", "check",
                "once", "unless", "when", "only if", ";", "then", "should"};

        @Test
        @DisplayName("on 3,000 seeded requests, what a request asks to be done only ever shrinks: no new value, no new "
                + "change or send, the same way, number, recipient, amounts and reasons to offer, and no value left "
                + "out is asked")
        void neverWidens() {
            Random random = new Random(6767);
            for (int i = 0; i < 3_000; i++) {
                StringBuilder b = new StringBuilder();
                for (int k = 2 + random.nextInt(12); k > 0; k--) {
                    if (b.length() > 0) {
                        b.append(' ');
                    }
                    b.append(PIECES[random.nextInt(PIECES.length)]);
                }
                String words = b.toString();
                List<ClauseScanner.Value> values = new ArrayList<>();
                Map<TaskTarget, String> keys = new LinkedHashMap<>();
                List<TaskTarget> targets = new ArrayList<>();
                for (String[] value : VALUES) {
                    int at = words.indexOf(value[1]);
                    if (at >= 0) {
                        ClauseScanner.Value kept = v(words, value[0], value[1]);
                        values.add(kept);
                        keys.put(kept.target(), value[0]);
                        targets.add(kept.target());
                    }
                }
                TaskMode mode = random.nextBoolean() ? TaskMode.WRITE : TaskMode.READ;
                TaskSlot way = mode == TaskMode.WRITE && random.nextBoolean()
                        ? new TaskSlot(random.nextBoolean() ? "BUY" : "SELL", 0, 1) : null;
                boolean send = random.nextBoolean();
                Set<OfferCause> offer = random.nextBoolean() ? EnumSet.of(OfferCause.UNNAMED)
                        : EnumSet.noneOf(OfferCause.class);
                ReadingMapper.Reading reading = new ReadingMapper.Reading(mode, targets, way, null, send, null,
                        offer, List.of());
                TaskSpec before = ReadingMapper.map(reading, ACTIONS, INFO);
                ClauseScanner.Result negation = SCANNER.scan(words, values, CUES, COMPANY, ZoneOffset.UTC);
                TaskSpec after = ReadingMapper.map(reading, ACTIONS, INFO, negation, keys);

                assertThat(new HashSet<>(before.targets())).as(words).containsAll(after.targets());
                if (after.mode() == TaskMode.WRITE) {
                    assertThat(before.mode()).as(words).isEqualTo(TaskMode.WRITE);
                    assertThat(after.direction()).as(words).isEqualTo(before.direction());
                    assertThat(after.quantity()).as(words).isEqualTo(before.quantity());
                }
                if (after.sendAsked()) {
                    assertThat(before.sendAsked()).as(words).isTrue();
                    assertThat(after.recipient()).as(words).isEqualTo(before.recipient());
                }
                assertThat(after.offer()).as(words).isEqualTo(before.offer());
                assertThat(after.ceilings()).as(words).isEqualTo(before.ceilings());
                Set<String> left = negation.excludedKeys();
                for (TaskTarget t : after.targets()) {
                    assertThat(left).as(words).doesNotContain(keys.get(t));
                }
                for (Clause c : after.clauses()) {
                    if (c.effect() == Clause.Effect.READ && c.asked()) {
                        assertThat(c.targets()).as(words).allSatisfy(t -> assertThat(left).doesNotContain(keys.get(t)));
                    }
                }
                assertThat(after.clauses().size()).as(words).isLessThanOrEqualTo(ReadingMapper.MOST_PARTS);
                // Build order step 68: a part only asked about is never asked; one asked on a condition only where
                // the reading asked that effect, and only it carries conditions.
                for (Clause c : after.clauses()) {
                    if (c.mood() == Clause.Mood.QUESTION) {
                        assertThat(c.asked()).as(words).isFalse();
                    }
                    if (c.mood() == Clause.Mood.CONDITION && c.effect() == Clause.Effect.CHANGE) {
                        assertThat(before.mode()).as(words).isEqualTo(TaskMode.WRITE);
                    }
                    if (c.mood() == Clause.Mood.CONDITION && c.effect() == Clause.Effect.SEND) {
                        assertThat(before.sendAsked()).as(words).isTrue();
                    }
                    if (c.mood() != Clause.Mood.CONDITION) {
                        assertThat(c.conditions()).as(words).isEmpty();
                    }
                    assertThat(c.conditions().size()).as(words).isLessThanOrEqualTo(Clause.MOST_CONDITIONS);
                }
            }
        }
    }
}
