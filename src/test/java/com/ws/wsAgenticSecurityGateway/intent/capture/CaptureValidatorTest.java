package com.ws.wsAgenticSecurityGateway.intent.capture;

import com.ws.wsAgenticSecurityGateway.intent.model.CaptureInfo;
import com.ws.wsAgenticSecurityGateway.intent.model.CaptureMethod;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskMode;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSlot;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSpec;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskTarget;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The capture validator (intent-authZ MVP, piece 4): code checks every value the model wrote against the person's
 * exact words. The model only copies quotes; code finds them in the words, computes the positions, reads numbers and
 * recipients itself, and drops anything it can't verify. A dropped company makes the task open (reads allowed up to a
 * limit), never wrongly narrow.
 */
class CaptureValidatorTest {

    private static final Pattern TICKER = Pattern.compile(IntentCaptureDefaults.TARGET_PATTERN);
    private static final CaptureInfo INFO = new CaptureInfo(CaptureMethod.MODEL, null, "test-model", "hash", "p", "v");
    private final CaptureValidator validator = new CaptureValidator(TICKER, 10);

    private CaptureValidator.Validated run(String words, String modelJson) {
        return validator.validate(words, modelJson, INFO);
    }

    private static String out(String mode, String targets, boolean unnamed, String side, String qty,
                              boolean send, String recipient) {
        return "{\"mode\":\"" + mode + "\",\"targets\":[" + targets + "],\"unnamedTargets\":" + unnamed
                + ",\"side\":" + side + ",\"quantity\":" + qty + ",\"sendAsked\":" + send
                + ",\"recipient\":" + recipient + "}";
    }

    private static String t(String value, String quote) {
        return "{\"value\":\"" + value + "\",\"quote\":\"" + quote + "\"}";
    }

    private static String side(String value, String quote) {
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
            assertThat(s.open()).isFalse();
            assertThat(s.targets()).containsExactly(new TaskTarget("TSLA", 9, 14, TaskTarget.Provenance.MAPPED));
            assertThat(s.sendAsked()).isFalse();
            assertThat(s.capture()).isEqualTo(INFO);
        }

        @Test
        @DisplayName("'Buy 10 MSFT' → write, MSFT literal, side BUY, quantity 10, all pointing at the words")
        void order() {
            String words = "Buy 10 MSFT";
            TaskSpec s = run(words, out("WRITE", t("MSFT", "MSFT"), false, side("BUY", "Buy"), q("10"), false, "null"))
                    .spec();
            assertThat(s.mode()).isEqualTo(TaskMode.WRITE);
            assertThat(s.targets()).containsExactly(new TaskTarget("MSFT", 7, 11, TaskTarget.Provenance.LITERAL));
            assertThat(s.side()).isEqualTo(new TaskSlot("BUY", 0, 3));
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
            assertThat(s.open()).isTrue();
            assertThat(s.targets()).isEmpty();
        }

        @Test
        @DisplayName("'tesla and its peers' → TSLA named and the task open for the peers")
        void namedPlusPeers() {
            TaskSpec s = run("compare tesla and its peers", out("READ", t("TSLA", "tesla"), true, "null", "null",
                    false, "null")).spec();
            assertThat(s.open()).isTrue();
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
                assertThat(s.open()).as(c[0]).isTrue();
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
                assertThat(named(c[0], c[1], c[2]).open()).as(c[0]).isFalse();
            }
        }

        @Test
        @DisplayName("a comparison doesn't change the mode, the side, the amount or a send")
        void onlyOpens() {
            String words = "Buy 10 TSLA versus holding";
            TaskSpec s = run(words, out("WRITE", t("TSLA", "TSLA"), false, side("BUY", "Buy"), q("10"), false, "null"))
                    .spec();
            assertThat(s.open()).isTrue();
            assertThat(s.mode()).isEqualTo(TaskMode.WRITE);
            assertThat(s.side()).isEqualTo(new TaskSlot("BUY", 0, 3));
            assertThat(s.quantity()).isEqualTo(new TaskSlot("10", 4, 6));
            assertThat(s.sendAsked()).isFalse();
            assertThat(CaptureValidator.VERSION).isEqualTo("validator-v2");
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
            assertThat(v.spec().open()).isTrue();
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
        @DisplayName("a value that isn't a ticker shape (e.g. the company name) is dropped; the task becomes open")
        void badFormatDropped() {
            CaptureValidator.Validated v = run("tesla news",
                    out("READ", t("Tesla Motors", "tesla"), false, "null", "null", false, "null"));
            assertThat(v.spec().targets()).isEmpty();
            assertThat(v.spec().open()).isTrue();
        }

        @Test
        @DisplayName("tickers with a class or exchange suffix are allowed")
        void suffixes() {
            TaskSpec s = run("tsla and brk.b and tsco.lon", out("READ",
                    t("TSLA", "tsla") + "," + t("BRK.B", "brk.b") + "," + t("TSCO.LON", "tsco.lon"),
                    false, "null", "null", false, "null")).spec();
            assertThat(s.targets()).extracting(TaskTarget::value).containsExactly("TSLA", "BRK.B", "TSCO.LON");
        }

        @Test
        @DisplayName("a value not in capitals is the name copied, not a code: dropped, never upper-cased into a fake code")
        void notCapitalsDropped() {
            CaptureValidator.Validated v = run("show me AMD and Intel prices",
                    out("READ", t("AMD", "AMD") + "," + t("Intel", "Intel"), false, "null", "null", false, "null"));
            assertThat(v.spec().targets()).extracting(TaskTarget::value).containsExactly("AMD");
            assertThat(v.spec().open()).isTrue();
            assertThat(run("tsla news", out("READ", t("tsla", "tsla"), false, "null", "null", false, "null"))
                    .spec().targets()).isEmpty();
        }

        @Test
        @DisplayName("a company named both inside an email address and in the text is found in the text")
        void skipsMatchInsideRecipient() {
            String words = "send to tesla.fan@example.com the tesla news";
            TaskSpec s = run(words, out("READ", t("TSLA", "tesla"), false, "null", "null", true,
                    q("tesla.fan@example.com"))).spec();
            assertThat(s.targets()).containsExactly(new TaskTarget("TSLA", 34, 39, TaskTarget.Provenance.MAPPED));
            assertThat(s.open()).isFalse();
            assertThat(s.recipient().value()).isEqualTo("tesla.fan@example.com");
        }

        @Test
        @DisplayName("the same company named twice is kept once, preferring the literal mention")
        void duplicates() {
            String words = "Apple (AAPL) news";
            TaskSpec s = run(words, out("READ", t("AAPL", "Apple") + "," + t("AAPL", "AAPL"),
                    false, "null", "null", false, "null")).spec();
            assertThat(s.targets()).containsExactly(new TaskTarget("AAPL", 7, 11, TaskTarget.Provenance.LITERAL));
            assertThat(s.open()).isFalse();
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
    @DisplayName("side, quantity and recipient")
    class Slots {

        @Test
        @DisplayName("side and quantity are kept only for an order (WRITE)")
        void onlyForWrite() {
            TaskSpec s = run("is MSFT a good buy at 10", out("READ", t("MSFT", "MSFT"), false,
                    side("BUY", "buy"), q("10"), false, "null")).spec();
            assertThat(s.side()).isNull();
            assertThat(s.quantity()).isNull();
        }

        @Test
        @DisplayName("side must agree with the word quoted: 'purchase' is BUY, 'sell' can't be BUY")
        void sideCue() {
            assertThat(run("purchase 5 MSFT", out("WRITE", t("MSFT", "MSFT"), false, side("BUY", "purchase"),
                    q("5"), false, "null")).spec().side()).isEqualTo(new TaskSlot("BUY", 0, 8));
            assertThat(run("sell 5 MSFT", out("WRITE", t("MSFT", "MSFT"), false, side("BUY", "sell"),
                    q("5"), false, "null")).spec().side()).isNull();
            assertThat(run("sell 5 MSFT", out("WRITE", t("MSFT", "MSFT"), false, side("SELL", "sell"),
                    q("5"), false, "null")).spec().side()).isEqualTo(new TaskSlot("SELL", 0, 4));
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
        @DisplayName("a limit is not an amount: 'up to', 'a maximum of', 'at most', 'less than'… before or after the number")
        void ceilingsDropped() {
            for (String words : new String[]{"buy up to 10 MSFT", "buy at most 10 MSFT", "buy a maximum of 10 MSFT",
                    "buy max. 10 MSFT", "buy max: 10 MSFT", "buy up to about 10 MSFT", "buy not more than 10 MSFT",
                    "buy no more than 10 MSFT", "buy less than 10 MSFT", "buy fewer than 10 MSFT", "buy under 10 MSFT",
                    "buy 10 MSFT at most", "buy MSFT, 10 shares max", "buy 10 MSFT or less", "buy 10 MSFT tops"}) {
                assertThat(qty(words, "10")).as(words).isNull();
            }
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
        @DisplayName("a message with both buy and sell leaves the side unpinned (each order still asks)")
        void bothSidesUnpinned() {
            CaptureValidator.Validated v = run("Sell 5 MSFT and buy 10 AAPL", out("WRITE",
                    t("MSFT", "MSFT") + "," + t("AAPL", "AAPL"), false, side("SELL", "Sell"), q("5"), false, "null"));
            assertThat(v.spec().side()).isNull();
            assertThat(v.spec().quantity()).isNull();
            assertThat(v.spec().targets()).extracting(TaskTarget::value).containsExactly("MSFT", "AAPL");
        }

        private String qty(String words, String quote) {
            TaskSlot slot = run(words, out("WRITE", t("MSFT", "MSFT"), false, side("BUY", "buy"), q(quote),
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
        @DisplayName("a valid answer has no fallback cause")
        void validHasNoCause() {
            CaptureValidator.Validated v = run("MSFT news", out("READ", t("MSFT", "MSFT"), false, "null", "null",
                    false, "null"));
            assertThat(v.fallbackCause()).isNull();
            assertThat(v.spec()).isNotNull();
        }
    }
}
