package com.ws.wsAgenticSecurityGateway.protocol.a2a.reply;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.protocol.a2a.reply.A2aReply.Kind;
import com.ws.wsAgenticSecurityGateway.protocol.a2a.reply.A2aReply.Part;
import com.ws.wsAgenticSecurityGateway.protocol.a2a.reply.A2aReply.State;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Another agent's reply, read once (engine plan M2 Stage 8, design Decision 13 and 5.10): both dialects, the real final
 * state, every part of the message and the artifacts, and the file rule with its sizes and budget.
 */
class A2aReplyTest {

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final int MIB = 1024 * 1024;

    private static JsonNode json(String s) {
        try {
            return JSON.readTree(s);
        } catch (Exception e) {
            throw new IllegalArgumentException(e);
        }
    }

    private static A2aReply task03(String state, String parts) {
        return A2aReply.parse(json("{\"kind\":\"task\",\"id\":\"t\",\"status\":{\"state\":\"" + state
                + "\",\"message\":{\"kind\":\"message\",\"role\":\"agent\",\"parts\":" + parts + "}}}"));
    }

    private static String b64(byte[] bytes) {
        return Base64.getEncoder().encodeToString(bytes);
    }

    private static String b64(String text) {
        return b64(text.getBytes(StandardCharsets.UTF_8));
    }

    private static String fileJson(String name, String bytes) {
        return "{\"kind\":\"file\",\"file\":{\"name\":\"" + name + "\",\"mimeType\":\"text/plain\",\"bytes\":\""
                + bytes + "\"}}";
    }

    private static byte[] text(int size) {
        byte[] b = new byte[size];
        Arrays.fill(b, (byte) 'a');
        return b;
    }

    // ── States ─────────────────────────────────────────────────────────────────────────────────────────────────

    @ParameterizedTest(name = "{0} reads as {1}")
    @CsvSource({
            "completed, COMPLETED", "TASK_STATE_COMPLETED, COMPLETED",
            "failed, FAILED", "TASK_STATE_FAILED, FAILED",
            "rejected, REJECTED", "TASK_STATE_REJECTED, REJECTED",
            "canceled, CANCELED", "cancelled, CANCELED", "TASK_STATE_CANCELED, CANCELED",
            "input-required, INPUT_REQUIRED", "TASK_STATE_INPUT_REQUIRED, INPUT_REQUIRED", "Input Required, INPUT_REQUIRED",
            "auth-required, AUTH_REQUIRED", "TASK_STATE_AUTH_REQUIRED, AUTH_REQUIRED",
            "submitted, NOT_FINISHED", "working, NOT_FINISHED", "TASK_STATE_WORKING, NOT_FINISHED",
            "unknown, UNREADABLE", "TASK_STATE_UNSPECIFIED, UNREADABLE", "done, UNREADABLE"
    })
    @DisplayName("every spelling of every state reads one way; only completed counts as finished")
    void states(String state, State expected) {
        A2aReply r = task03(state, "[]");
        assertThat(r.state()).isEqualTo(expected);
        assertThat(r.completed()).isEqualTo(expected == State.COMPLETED);
        A2aReply wrapped = A2aReply.parse(json("{\"task\":{\"id\":\"t\",\"status\":{\"state\":\"" + state + "\"}}}"));
        assertThat(wrapped.state()).as("the 1.0 task wrapper").isEqualTo(expected);
    }

    @Test
    @DisplayName("Build order step 88: a task that stopped partway (input or sign-in needed) says so and keeps its own "
            + "ids, so the next message can continue it; a finished task, a message or an unusable id doesn't")
    void stoppedPartway() {
        A2aReply input = A2aReply.parse(json("{\"kind\":\"task\",\"id\":\"task-7\",\"contextId\":\"ctx-3\","
                + "\"status\":{\"state\":\"input-required\",\"message\":{\"kind\":\"message\",\"role\":\"agent\","
                + "\"parts\":[{\"kind\":\"text\",\"text\":\"Which fiscal year?\"}]}}}"));
        assertThat(input.interrupted()).isTrue();
        assertThat(input.taskId()).isEqualTo("task-7");
        assertThat(input.contextId()).isEqualTo("ctx-3");
        assertThat(input.egressText()).isEqualTo("Which fiscal year?");
        A2aReply signIn = A2aReply.parse(json("{\"task\":{\"id\":\"task-8\",\"status\":{\"state\":"
                + "\"TASK_STATE_AUTH_REQUIRED\"}}}"));
        assertThat(signIn.interrupted()).as("the 1.0 wrapper").isTrue();
        assertThat(signIn.taskId()).isEqualTo("task-8");
        assertThat(signIn.contextId()).isNull();
        assertThat(task03("completed", "[]").interrupted()).isFalse();
        assertThat(task03("completed", "[]").taskId()).as("a finished task keeps its id too").isEqualTo("t");
        A2aReply message = A2aReply.parse(json("{\"kind\":\"message\",\"role\":\"agent\",\"taskId\":\"x\","
                + "\"parts\":[{\"kind\":\"text\",\"text\":\"hi\"}]}"));
        assertThat(message.interrupted()).isFalse();
        assertThat(message.taskId()).isNull();
        for (String bad : List.of("\"has space\"", "\"" + "a".repeat(257) + "\"", "5", "{}", "\"\"", "\"t\\u00e9\"")) {
            A2aReply r = A2aReply.parse(json("{\"kind\":\"task\",\"id\":" + bad + ",\"status\":{\"state\":"
                    + "\"input-required\"}}"));
            assertThat(r.taskId()).as(bad).isNull();
            assertThat(r.interrupted()).as("still stopped partway, but with nothing to continue").isTrue();
        }
    }

    @Test
    @DisplayName("a blank, numeric or object state can't be passed on; a task with no state is finished")
    void oddStates() {
        assertThat(task03("", "[]").state()).isEqualTo(State.UNREADABLE);
        assertThat(A2aReply.parse(json("{\"kind\":\"task\",\"status\":{\"state\":5}}")).state())
                .isEqualTo(State.UNREADABLE);
        assertThat(A2aReply.parse(json("{\"kind\":\"task\",\"status\":{\"state\":{}}}")).state())
                .isEqualTo(State.UNREADABLE);
        assertThat(A2aReply.parse(json("{\"kind\":\"task\",\"status\":{}}")).state()).isEqualTo(State.COMPLETED);
        assertThat(A2aReply.parse(json("{\"kind\":\"task\",\"status\":{\"state\":null}}")).state())
                .isEqualTo(State.COMPLETED);
    }

    @Test
    @DisplayName("a message, in either dialect, is a finished reply")
    void messages() {
        A2aReply m03 = A2aReply.parse(json("{\"kind\":\"message\",\"role\":\"agent\",\"parts\":[{\"kind\":\"text\",\"text\":\"hi\"}]}"));
        A2aReply m10 = A2aReply.parse(json("{\"message\":{\"role\":\"ROLE_AGENT\",\"parts\":[{\"text\":\"hi\"}]}}"));
        A2aReply bare10 = A2aReply.parse(json("{\"role\":\"agent\",\"messageId\":\"m\",\"parts\":[{\"text\":\"hi\"}]}"));
        for (A2aReply r : List.of(m03, m10, bare10)) {
            assertThat(r.state()).isEqualTo(State.COMPLETED);
            assertThat(r.task()).isFalse();
            assertThat(r.summary()).isEqualTo("hi");
            assertThat(r.sentence()).isNull();
        }
    }

    @Test
    @DisplayName("anything that isn't a reply can't be passed on")
    void notAReply() {
        for (String s : new String[]{"null", "[]", "\"text\"", "5", "{}", "{\"kind\":\"status-update\",\"status\":{\"state\":\"completed\"}}",
                "{\"result\":{\"kind\":\"message\"}}"}) {
            assertThat(A2aReply.parse(json(s)).state()).as(s).isEqualTo(State.UNREADABLE);
        }
        assertThat(A2aReply.parse(null).state()).isEqualTo(State.UNREADABLE);
        assertThat(A2aReply.parse(null).sentence()).isEqualTo(A2aReply.CANT_PASS_ON);
    }

    // ── Sentences ──────────────────────────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("an unfinished reply says why first, then passes on what the other agent sent")
    void unfinishedSentences() {
        String parts = "[{\"kind\":\"text\",\"text\":\"Which market: US or India?\"}]";
        assertThat(texts(task03("input-required", parts).replyParts()))
                .containsExactly("The other agent needs more information and did not finish.", "Which market: US or India?");
        assertThat(texts(task03("auth-required", parts).replyParts()))
                .containsExactly("The other agent needs a sign-in and did not finish.", "Which market: US or India?");
        assertThat(texts(task03("working", parts).replyParts()))
                .containsExactly("The other agent had not finished when it replied.", "Which market: US or India?");
        assertThat(texts(task03("bogus", parts).replyParts()))
                .containsExactly("The other agent ended in a state that can't be passed on.", "Which market: US or India?");
        assertThat(task03("input-required", parts).summary()).as("the summary stays the other agent's text")
                .isEqualTo("Which market: US or India?");
    }

    @Test
    @DisplayName("a failed, declined or canceled task gets a sentence only when the other agent sent no text")
    void endedSentences() {
        assertThat(task03("failed", "[]").sentence()).isEqualTo("The other agent reported that the task failed.");
        assertThat(task03("rejected", "[]").sentence()).isEqualTo("The other agent declined the task.");
        assertThat(task03("canceled", "[]").sentence()).isEqualTo("The task was canceled.");
        assertThat(task03("failed", "[{\"kind\":\"text\",\"text\":\"   \"}]").sentence()).as("blank text is no text")
                .isEqualTo("The other agent reported that the task failed.");
        assertThat(task03("failed", "[{\"kind\":\"text\",\"text\":\"Quota used up\"}]").sentence()).isNull();
        assertThat(texts(task03("failed", "[{\"kind\":\"text\",\"text\":\"Quota used up\"}]").replyParts()))
                .containsExactly("Quota used up");
        assertThat(task03("completed", "[]").sentence()).isNull();
    }

    // ── Parts and artifacts ────────────────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("every part is read in sequence in both dialects; metadata is never kept")
    void partsInSequence() {
        A2aReply r03 = A2aReply.parse(json("""
                {"kind":"message","role":"agent","metadata":{"hidden":"m-secret"},"parts":[
                  {"kind":"text","text":"one","metadata":{"hidden":"p-secret"}},
                  {"kind":"data","data":{"b":1,"a":"x"}},
                  {"kind":"file","file":{"name":"r.pdf","mimeType":"application/pdf","uri":"https://f.example/r.pdf"}},
                  {"kind":"text","text":"two"}]}"""));
        A2aReply r10 = A2aReply.parse(json("""
                {"message":{"role":"ROLE_AGENT","metadata":{"hidden":"m-secret"},"parts":[
                  {"text":"one","metadata":{"hidden":"p-secret"}},
                  {"data":{"b":1,"a":"x"}},
                  {"url":"https://f.example/r.pdf","filename":"r.pdf","mediaType":"application/pdf"},
                  {"text":"two"}]}}"""));
        for (A2aReply r : List.of(r03, r10)) {
            assertThat(r.parts()).extracting(Part::kind)
                    .containsExactly(Kind.TEXT, Kind.DATA, Kind.FILE_URI, Kind.TEXT);
            Part file = r.parts().get(2);
            assertThat(file.name()).isEqualTo("r.pdf");
            assertThat(file.mediaType()).isEqualTo("application/pdf");
            assertThat(file.uri()).isEqualTo("https://f.example/r.pdf");
            assertThat(r.summary()).isEqualTo("one");
            assertThat(r.egressText()).isEqualTo("one\n{\"a\":\"x\",\"b\":1}\nr.pdf https://f.example/r.pdf\ntwo");
            assertThat(r.egressText()).doesNotContain("secret");
        }
    }

    @Test
    @DisplayName("artifacts are read after the message, with their names; empty artifacts are dropped")
    void artifacts() {
        A2aReply r = A2aReply.parse(json("""
                {"kind":"task","status":{"state":"completed","message":{"kind":"message","role":"agent","parts":[{"kind":"text","text":"done"}]}},
                 "artifacts":[
                   {"artifactId":"a1","name":"Summary","description":"The short form","metadata":{"hidden":"a-secret"},
                    "parts":[{"kind":"text","text":"art text"},{"kind":"data","data":[1,2]}]},
                   {"artifactId":"a2","name":"Empty","parts":[]},
                   {"name":"No id","parts":[{"kind":"text","text":"x"}]}],
                 "history":[{"kind":"message","role":"user","parts":[{"kind":"text","text":"history-only"}]}]}"""));
        assertThat(r.artifacts()).extracting(A2aReply.Artifact::name).containsExactly("Summary", "No id");
        assertThat(r.artifacts().get(0).id()).isEqualTo("a1");
        assertThat(r.artifacts().get(1).id()).as("a missing id is minted").isNotBlank();
        assertThat(r.egressText()).isEqualTo("done\nSummary\nThe short form\nart text\n[1,2]\nNo id\nx");
        assertThat(r.egressText()).doesNotContain("history-only").doesNotContain("secret");
    }

    @Test
    @DisplayName("a reply that is only artifacts still reads, its message empty")
    void onlyArtifacts() {
        A2aReply r = A2aReply.parse(json("""
                {"kind":"task","status":{"state":"completed"},"artifacts":[{"artifactId":"a","parts":[{"kind":"text","text":"result"}]}]}"""));
        assertThat(r.completed()).isTrue();
        assertThat(r.parts()).isEmpty();
        assertThat(r.summary()).isEmpty();
        assertThat(r.egressText()).isEqualTo("result");
    }

    @Test
    @DisplayName("names and descriptions are one line; parts that aren't objects, or text that isn't text, are skipped")
    void oddParts() {
        A2aReply r = A2aReply.parse(json("""
                {"kind":"task","status":{"state":"completed","message":{"parts":[5,"x",{"kind":"text","text":7},{"kind":"data","data":null},{"kind":"text","text":"ok"}]}},
                 "artifacts":[{"artifactId":"a","name":"Line\\none\\u0000","parts":[{"kind":"text","text":"t"}]}]}"""));
        assertThat(texts(r.parts())).containsExactly("ok");
        assertThat(r.artifacts().get(0).name()).isEqualTo("Line one");
    }

    // ── Files ──────────────────────────────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("a text file of up to 1 MiB is passed on, its text read by the egress check")
    void textFilePassed() {
        A2aReply r = task03("completed", "[" + fileJson("notes.txt", b64("line one\nline two é")) + "]");
        Part p = r.parts().get(0);
        assertThat(p.kind()).isEqualTo(Kind.FILE_TEXT);
        assertThat(p.text()).isEqualTo("line one\nline two é");
        assertThat(p.mediaType()).isEqualTo("text/plain");
        assertThat(Base64.getDecoder().decode(p.base64())).isEqualTo("line one\nline two é".getBytes(StandardCharsets.UTF_8));
        assertThat(r.egressText()).isEqualTo("notes.txt\nline one\nline two é");

        A2aReply exact = task03("completed", "[" + fileJson("big.txt", b64(text(MIB))) + "]");
        assertThat(exact.parts().get(0).kind()).as("exactly 1 MiB").isEqualTo(Kind.FILE_TEXT);
    }

    @Test
    @DisplayName("a file over 1 MiB is withheld with its size, worked out from the encoded length")
    void bigFileWithheld() {
        A2aReply r = task03("completed", "[" + fileJson("big.txt", b64(text(MIB + 1))) + "]");
        Part p = r.parts().get(0);
        assertThat(p.kind()).isEqualTo(Kind.WITHHELD);
        assertThat(p.text()).isEqualTo("The other agent sent a file that couldn't be checked, so it wasn't passed on: big.txt, "
                + (MIB + 1) + " bytes.");
        assertThat(r.egressText()).isEqualTo(p.text());
        // The size comes from the length alone: characters that aren't base64 are never decoded when it is too big.
        String notDecodable = "!".repeat(4 * (MIB / 3) + 8);
        assertThat(task03("completed", "[" + fileJson("x.bin", notDecodable) + "]").parts().get(0).text())
                .isEqualTo(A2aReply.WITHHELD + ": x.bin, " + A2aReply.decodedLength(notDecodable) + " bytes.");
    }

    @Test
    @DisplayName("a file that isn't strict UTF-8 text, or holds a NUL, is withheld with its size")
    void binaryWithheld() {
        for (byte[] bytes : List.of(new byte[]{(byte) 0xff, 1, 2}, new byte[]{'a', 0, 'b'},
                new byte[]{(byte) 0xed, (byte) 0xa0, (byte) 0x80})) {
            Part p = task03("completed", "[" + fileJson("blob.bin", b64(bytes)) + "]").parts().get(0);
            assertThat(p.kind()).isEqualTo(Kind.WITHHELD);
            assertThat(p.text()).isEqualTo(A2aReply.WITHHELD + ": blob.bin, " + bytes.length + " bytes.");
        }
        // A text type doesn't make bytes text.
        Part declared = A2aReply.parse(json("{\"kind\":\"message\",\"parts\":[{\"kind\":\"file\",\"file\":{\"name\":\"a.csv\","
                + "\"mimeType\":\"text/csv\",\"bytes\":\"" + b64(new byte[]{(byte) 0xc3}) + "\"}}]}")).parts().get(0);
        assertThat(declared.kind()).isEqualTo(Kind.WITHHELD);
    }

    @Test
    @DisplayName("inline data that isn't base64, or a file with nothing in it, is withheld without a size")
    void undecodableWithheld() {
        assertThat(task03("completed", "[" + fileJson("x.txt", "@@not base64@@") + "]").parts().get(0).text())
                .isEqualTo(A2aReply.WITHHELD + ": x.txt.");
        assertThat(A2aReply.parse(json("{\"kind\":\"message\",\"parts\":[{\"kind\":\"file\",\"file\":{\"bytes\":\"@@\"}}]}"))
                .parts().get(0).text()).isEqualTo(A2aReply.WITHHELD + ".");
        assertThat(A2aReply.parse(json("{\"kind\":\"message\",\"parts\":[{\"kind\":\"file\",\"file\":{\"name\":\"e\"}}]}"))
                .parts().get(0).text()).isEqualTo(A2aReply.WITHHELD + ": e.");
        assertThat(A2aReply.parse(json("{\"kind\":\"message\",\"parts\":[{\"kind\":\"file\",\"file\":{\"bytes\":\""
                + b64(new byte[]{(byte) 0xff}) + "\"}}]}")).parts().get(0).text())
                .as("no name: the size alone").isEqualTo(A2aReply.WITHHELD + ": 1 byte.");
    }

    @Test
    @DisplayName("one reply passes on at most 4 MiB of inline files, counted across the message and the artifacts")
    void inlineBudget() {
        String mib = fileJson("f.txt", b64(text(MIB)));
        A2aReply r = A2aReply.parse(json("{\"kind\":\"task\",\"status\":{\"state\":\"completed\",\"message\":{\"parts\":["
                + mib + "," + mib + "," + mib + "]}},\"artifacts\":[{\"artifactId\":\"a\",\"parts\":[" + mib + "," + mib
                + "," + fileJson("small.txt", b64("s")) + "]}]}"));
        assertThat(r.parts()).extracting(Part::kind).containsOnly(Kind.FILE_TEXT);
        List<Part> art = r.artifacts().get(0).parts();
        assertThat(art.get(0).kind()).as("the fourth MiB fits").isEqualTo(Kind.FILE_TEXT);
        assertThat(art.get(1).kind()).as("the fifth doesn't").isEqualTo(Kind.WITHHELD);
        assertThat(art.get(1).text()).isEqualTo(A2aReply.WITHHELD + ": f.txt, " + MIB + " bytes.");
        assertThat(art.get(2).kind()).as("a withheld file uses none of the budget, but the budget is full")
                .isEqualTo(Kind.WITHHELD);
    }

    @Test
    @DisplayName("withheld files don't take budget: a later small file still passes")
    void withheldTakesNoBudget() {
        String mib = fileJson("f.txt", b64(text(MIB)));
        String bin = fileJson("b.bin", b64(new byte[MIB]));
        A2aReply r = task03("completed", "[" + bin + "," + mib + "," + mib + "," + mib + "," + mib + "]");
        assertThat(r.parts()).extracting(Part::kind)
                .containsExactly(Kind.WITHHELD, Kind.FILE_TEXT, Kind.FILE_TEXT, Kind.FILE_TEXT, Kind.FILE_TEXT);
    }

    @Test
    @DisplayName("names are cut at 256 characters, never inside one; odd media types aren't passed on")
    void namesAndTypes() {
        String longName = "é".repeat(300);
        Part p = A2aReply.parse(json("{\"kind\":\"message\",\"parts\":[{\"kind\":\"file\",\"file\":{\"name\":\"" + longName
                + "\",\"mimeType\":\"text/plain; charset=x\\r\\nX: y\",\"uri\":\"https://f/x\"}}]}")).parts().get(0);
        assertThat(p.name()).hasSize(256);
        assertThat(p.mediaType()).isNull();
        String emoji = "😀".repeat(300); // a character made of two chars
        Part e = A2aReply.parse(json("{\"kind\":\"message\",\"parts\":[{\"kind\":\"file\",\"file\":{\"name\":\"" + emoji
                + "\",\"uri\":\"https://f/x\"}}]}")).parts().get(0);
        assertThat(e.name().codePointCount(0, e.name().length())).isEqualTo(256);
        assertThat(Character.isHighSurrogate(e.name().charAt(e.name().length() - 1))).isFalse();
    }

    @Test
    @DisplayName("the decoded size from the encoded length: 3 bytes per 4 characters, less padding")
    void decodedLength() {
        for (int n = 0; n < 10; n++) {
            String s = b64(new byte[n]);
            assertThat(A2aReply.decodedLength(s)).as("%d bytes", n).isEqualTo(n);
        }
    }

    private static List<String> texts(List<Part> parts) {
        return parts.stream().filter(Part::plainText).map(Part::text).toList();
    }
}
