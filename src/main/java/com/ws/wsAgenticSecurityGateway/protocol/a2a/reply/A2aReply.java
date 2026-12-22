package com.ws.wsAgenticSecurityGateway.protocol.a2a.reply;

import com.fasterxml.jackson.databind.JsonNode;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin.Rfc8785;

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * Another agent's reply to a skill call, read once in one way for every use (engine plan M2 Stage 8, design Decision 13
 * and 5.10): its real final state, every part of its message and of its artifacts, and the file rule.
 *
 * <p><b>What is read.</b> Both dialects: a 0.3 result ({@code kind} "task" or "message", parts with a {@code kind}) and a
 * 1.0 result ({@code {"task": ...}} or {@code {"message": ...}}, parts with {@code text}, {@code data}, {@code raw} or
 * {@code url}). The state is lowercased, a leading {@code task_state_} is dropped and '-', '_' and spaces are removed, so
 * {@code "input-required"} and {@code "TASK_STATE_INPUT_REQUIRED"} read the same. A message, or a task with no state,
 * reads as completed; completed, failed, rejected and canceled keep their state; anything else (needs input, needs a
 * sign-in, submitted, working, unknown or unrecognised) reads as failed, with a plain sentence first. Metadata is never
 * read, kept or passed on.
 *
 * <p><b>Files (O6).</b> A file by reference is passed on as a reference and never fetched. A file with inline bytes is
 * passed on only when its decoded bytes are at most 1 MiB, the reply's passed-on inline files stay within 4 MiB, and the
 * bytes are text: strict UTF-8 with no NUL, whatever type the file declares. Any other file is replaced, in place, by a
 * sentence saying it wasn't passed on, with its name and size. The size comes from the encoded length when the file is
 * over 1 MiB, so it is never decoded; inline data that isn't valid base64 can't be measured, so its sentence leaves the
 * size out.
 *
 * <p><b>Egress text.</b> What the gateway's egress check reads: the message's parts, then the artifacts' names,
 * descriptions and parts; text as it came, data in its standard form (RFC 8785), a file by reference as its name and
 * address, a passed-on text file as its name and text, a withheld file as its sentence. Everything passed on is in it.
 */
public final class A2aReply {

    /** The largest inline file passed on, in decoded bytes. */
    public static final int MAX_FILE_BYTES = 1024 * 1024;
    /** The most inline file bytes one reply passes on. */
    public static final int MAX_INLINE_TOTAL = 4 * MAX_FILE_BYTES;
    /** File names are cut at this many characters. */
    static final int MAX_NAME = 256;

    static final String WITHHELD = "The other agent sent a file that couldn't be checked, so it wasn't passed on";
    static final String NEEDS_INPUT = "The other agent needs more information and did not finish.";
    static final String NEEDS_SIGN_IN = "The other agent needs a sign-in and did not finish.";
    static final String NOT_FINISHED_YET = "The other agent had not finished when it replied.";
    static final String CANT_PASS_ON = "The other agent ended in a state that can't be passed on.";
    static final String TASK_FAILED = "The other agent reported that the task failed.";
    static final String DECLINED = "The other agent declined the task.";
    static final String CANCELED_TASK = "The task was canceled.";

    /** A media type passed on as declared: a plain type/subtype, nothing more. */
    private static final Pattern MEDIA_TYPE = Pattern.compile(
            "[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]{0,126}/[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]{0,126}");
    private static final Pattern CONTROL = Pattern.compile("\\p{Cntrl}");

    /** The reply's final state as the caller is told it. */
    public enum State {
        COMPLETED, FAILED, REJECTED, CANCELED,
        /** Needs more information: read as failed. */
        INPUT_REQUIRED,
        /** Needs a sign-in: read as failed. */
        AUTH_REQUIRED,
        /** Submitted or working: read as failed. */
        NOT_FINISHED,
        /** Unknown, unrecognised, or not a reply at all: read as failed. */
        UNREADABLE
    }

    /**
     * What a part is once read: the other agent's text, a data value, a file by reference, a checked text file passed
     * on, or a file withheld (a sentence in its place, passed on as text).
     */
    public enum Kind { TEXT, DATA, FILE_URI, FILE_TEXT, WITHHELD }

    /**
     * One part as it is passed on.
     *
     * @param text      the text of a TEXT part; the decoded text of a FILE_TEXT part; a WITHHELD part's sentence
     * @param data      the value of a DATA part
     * @param name      a file's name (cut at 256 characters), or null
     * @param mediaType a file's declared media type when it is a plain type/subtype, or null
     * @param uri       a FILE_URI part's address
     * @param base64    a FILE_TEXT part's bytes, standard base64
     */
    public record Part(Kind kind, String text, JsonNode data, String name, String mediaType, String uri,
                       String base64) {

        static Part text(String text) {
            return new Part(Kind.TEXT, text, null, null, null, null, null);
        }

        static Part withheld(String sentence) {
            return new Part(Kind.WITHHELD, sentence, null, null, null, null, null);
        }

        /** Whether the part is passed on as plain text: the other agent's text, or a withheld file's sentence. */
        public boolean plainText() {
            return kind == Kind.TEXT || kind == Kind.WITHHELD;
        }
    }

    /** One artifact as it is passed on: never empty of parts. */
    public record Artifact(String id, String name, String description, List<Part> parts) {
    }

    /** A task's or conversation's id as the other agent named it: printable, no spaces, at most 256 characters. */
    private static final Pattern ID = Pattern.compile("[\\x21-\\x7E]{1,256}");

    private final State state;
    private final boolean task;
    private final boolean agentText;
    private final List<Part> parts;
    private final List<Artifact> artifacts;
    private final String taskId;
    private final String contextId;

    private A2aReply(State state, boolean task, boolean agentText, List<Part> parts, List<Artifact> artifacts) {
        this(state, task, agentText, parts, artifacts, null, null);
    }

    private A2aReply(State state, boolean task, boolean agentText, List<Part> parts, List<Artifact> artifacts,
                     String taskId, String contextId) {
        this.state = state;
        this.task = task;
        this.agentText = agentText;
        this.parts = List.copyOf(parts);
        this.artifacts = List.copyOf(artifacts);
        this.taskId = taskId;
        this.contextId = contextId;
    }

    /** Reads a {@code message/send} result. Never throws: anything that isn't a reply reads as {@link State#UNREADABLE}. */
    public static A2aReply parse(JsonNode result) {
        if (result == null || !result.isObject()) {
            return new A2aReply(State.UNREADABLE, false, false, List.of(), List.of());
        }
        JsonNode node = result;
        boolean isTask;
        if (!node.has("kind") && node.path("task").isObject()) {
            node = node.get("task");
            isTask = true;
        } else if (!node.has("kind") && !node.has("parts") && node.path("message").isObject()) {
            node = node.get("message");
            isTask = false;
        } else {
            String kind = node.path("kind").asText("");
            boolean task = "task".equals(kind) || (kind.isEmpty() && node.has("status"));
            boolean message = "message".equals(kind)
                    || (kind.isEmpty() && (node.has("parts") || node.has("role") || node.has("messageId")));
            if (!task && !message) {
                return new A2aReply(State.UNREADABLE, false, false, List.of(), List.of()); // not a reply to message/send
            }
            isTask = task;
        }
        Budget budget = new Budget();
        State state;
        JsonNode messageParts;
        if (isTask) {
            JsonNode status = node.path("status");
            state = state(status.get("state"));
            messageParts = status.path("message").path("parts");
        } else {
            state = State.COMPLETED;
            messageParts = node.path("parts");
        }
        List<Part> parts = new ArrayList<>();
        boolean agentText = read(messageParts, parts, budget);
        List<Artifact> artifacts = new ArrayList<>();
        if (isTask && node.path("artifacts").isArray()) {
            for (JsonNode a : node.get("artifacts")) {
                if (!a.isObject()) {
                    continue;
                }
                List<Part> ap = new ArrayList<>();
                read(a.path("parts"), ap, budget);
                if (!ap.isEmpty()) {
                    String id = a.path("artifactId").isTextual() && !a.get("artifactId").asText().isBlank()
                            ? a.get("artifactId").asText() : UUID.randomUUID().toString();
                    artifacts.add(new Artifact(id, words(a.get("name")), words(a.get("description")), ap));
                }
            }
        }
        // Build order step 88: a task's own ids, for the next message on the same task when it stopped partway.
        return new A2aReply(state, isTask, agentText, parts, artifacts, isTask ? id(node.get("id")) : null,
                isTask ? id(node.get("contextId")) : null);
    }

    /** An id as the other agent named it, or null when there is none or it can't be used as it is. */
    static String id(JsonNode value) {
        return value != null && value.isTextual() && ID.matcher(value.asText()).matches() ? value.asText() : null;
    }

    /**
     * Build order step 88: whether the other agent's task stopped partway because it needs more information or a
     * sign-in from the person, which the next message on the same task continues.
     */
    public boolean interrupted() {
        return task && (state == State.INPUT_REQUIRED || state == State.AUTH_REQUIRED);
    }

    /** Build order step 88: the other agent's task id as it named it; null for a message or an unusable id. */
    public String taskId() {
        return taskId;
    }

    /** Build order step 88: the conversation the task belongs to, as the other agent named it, or null. */
    public String contextId() {
        return contextId;
    }

    /** The state as the caller is told it; failed, rejected and canceled are kept, every other unfinished state fails. */
    public State state() {
        return state;
    }

    /** Whether the other agent finished the task: a message, or a task that completed. */
    public boolean completed() {
        return state == State.COMPLETED;
    }

    /** Whether the reply was a task (else a message). */
    public boolean task() {
        return task;
    }

    /**
     * The plain sentence that goes first in the reply passed on, or null: always for an unfinished or unreadable
     * state, and for failed, rejected and canceled when no text came back.
     */
    public String sentence() {
        return switch (state) {
            case INPUT_REQUIRED -> NEEDS_INPUT;
            case AUTH_REQUIRED -> NEEDS_SIGN_IN;
            case NOT_FINISHED -> NOT_FINISHED_YET;
            case UNREADABLE -> CANT_PASS_ON;
            case FAILED -> agentText ? null : TASK_FAILED;
            case REJECTED -> agentText ? null : DECLINED;
            case CANCELED -> agentText ? null : CANCELED_TASK;
            case COMPLETED -> null;
        };
    }

    /** The message's parts in the other agent's sequence, the file rule applied (the sentence not included). */
    public List<Part> parts() {
        return parts;
    }

    /** The reply's message as passed on: the sentence (when one applies), then the parts. */
    public List<Part> replyParts() {
        String s = sentence();
        if (s == null) {
            return parts;
        }
        List<Part> out = new ArrayList<>(parts.size() + 1);
        out.add(Part.text(s));
        out.addAll(parts);
        return out;
    }

    /** The other agent's artifacts, the file rule applied. */
    public List<Artifact> artifacts() {
        return artifacts;
    }

    /** The first text part of the other agent's message, as before Stage 8; empty when there is none. */
    public String summary() {
        for (Part p : parts) {
            if (p.kind() == Kind.TEXT) {
                return p.text();
            }
        }
        return "";
    }

    /** What the egress check reads: every part passed on, in sequence, the artifacts after the message. */
    public String egressText() {
        List<String> out = new ArrayList<>();
        parts.forEach(p -> add(out, egress(p)));
        for (Artifact a : artifacts) {
            add(out, a.name());
            add(out, a.description());
            a.parts().forEach(p -> add(out, egress(p)));
        }
        return String.join("\n", out);
    }

    // ── Reading ────────────────────────────────────────────────────────────────────────────────────────────────

    static State state(JsonNode value) {
        if (value == null || value.isNull() || value.isMissingNode()) {
            return State.COMPLETED; // a task with no state
        }
        if (!value.isTextual()) {
            return State.UNREADABLE;
        }
        String s = value.asText().toLowerCase(Locale.ROOT).replaceFirst("^task_state_", "").replaceAll("[-_\\s]", "");
        return switch (s) {
            case "completed" -> State.COMPLETED;
            case "failed" -> State.FAILED;
            case "rejected" -> State.REJECTED;
            case "canceled", "cancelled" -> State.CANCELED;
            case "inputrequired" -> State.INPUT_REQUIRED;
            case "authrequired" -> State.AUTH_REQUIRED;
            case "submitted", "working" -> State.NOT_FINISHED;
            default -> State.UNREADABLE;
        };
    }

    /** Reads parts into {@code out}; true when one of them was non-blank text from the other agent. */
    private static boolean read(JsonNode parts, List<Part> out, Budget budget) {
        boolean text = false;
        if (!parts.isArray()) {
            return false;
        }
        for (JsonNode p : parts) {
            if (!p.isObject()) {
                continue;
            }
            String kind = p.path("kind").asText("");
            if ("text".equals(kind) || (kind.isEmpty() && p.has("text"))) {
                if (p.path("text").isTextual()) {
                    String t = p.get("text").asText();
                    out.add(Part.text(t));
                    text |= !t.isBlank();
                }
            } else if ("data".equals(kind) || (kind.isEmpty() && p.has("data"))) {
                JsonNode data = p.get("data");
                if (data != null && !data.isNull() && !data.isMissingNode()) {
                    out.add(new Part(Kind.DATA, null, data, null, null, null, null));
                }
            } else if ("file".equals(kind) || (kind.isEmpty() && p.path("file").isObject())) {
                JsonNode f = p.path("file");
                String bytes = textOf(f, "bytes", "fileWithBytes");
                String uri = textOf(f, "uri", "fileWithUri");
                out.add(file(name(f.get("name")), mediaType(f, "mimeType", "mediaType"), bytes, uri, budget));
            } else if (kind.isEmpty() && (p.has("raw") || p.has("url"))) {
                out.add(file(name(p.get("filename")), mediaType(p, "mediaType", "mimeType"), textOf(p, "raw"),
                        textOf(p, "url"), budget));
            }
        }
        return text;
    }

    /** One file by the rule: a reference passes; inline bytes pass only as checked text within the limits. */
    static Part file(String name, String mediaType, String base64, String uri, Budget budget) {
        if (base64 == null) {
            if (uri != null && !uri.isBlank()) {
                return new Part(Kind.FILE_URI, null, null, name, mediaType, uri, null);
            }
            return Part.withheld(withheld(name, -1)); // a file with neither bytes nor an address
        }
        long size = decodedLength(base64);
        if (size > MAX_FILE_BYTES) {
            return Part.withheld(withheld(name, size)); // never decoded
        }
        byte[] bytes = decode(base64);
        if (bytes == null) {
            return Part.withheld(withheld(name, -1)); // not valid base64: its size can't be known
        }
        String text = budget.fits(bytes.length) ? strictText(bytes) : null;
        if (text == null) {
            return Part.withheld(withheld(name, bytes.length));
        }
        budget.take(bytes.length);
        return new Part(Kind.FILE_TEXT, text, null, name, mediaType, null, Base64.getEncoder().encodeToString(bytes));
    }

    /** "...wasn't passed on: {name}, {size} bytes."; without a name or a known size, those are left out. */
    static String withheld(String name, long size) {
        boolean named = name != null && !name.isBlank();
        if (size >= 0) {
            return WITHHELD + ": " + (named ? name + ", " : "") + size + (size == 1 ? " byte." : " bytes.");
        }
        return named ? WITHHELD + ": " + name + "." : WITHHELD + ".";
    }

    /** The decoded length from the encoded length alone: 3 bytes per 4 characters, less padding. */
    static long decodedLength(String base64) {
        int n = base64.length();
        int pad = 0;
        if (n > 0 && base64.charAt(n - 1) == '=') {
            pad++;
            if (n > 1 && base64.charAt(n - 2) == '=') {
                pad++;
            }
        }
        return (long) (n - pad) * 3 / 4;
    }

    private static byte[] decode(String base64) {
        try {
            return Base64.getDecoder().decode(base64);
        } catch (IllegalArgumentException e) {
            try {
                return Base64.getUrlDecoder().decode(base64);
            } catch (IllegalArgumentException again) {
                return null;
            }
        }
    }

    /** The bytes as text when they are strict UTF-8 with no NUL; null otherwise. */
    static String strictText(byte[] bytes) {
        try {
            String text = StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(bytes)).toString();
            return text.indexOf('\u0000') >= 0 ? null : text;
        } catch (CharacterCodingException e) {
            return null;
        }
    }

    private static String textOf(JsonNode node, String... keys) {
        for (String k : keys) {
            JsonNode v = node.get(k);
            if (v != null && v.isTextual()) {
                return v.asText();
            }
        }
        return null;
    }

    /** A file name on one line, cut at 256 characters (never inside a character); null when there is none. */
    static String name(JsonNode value) {
        String n = words(value);
        if (n == null || n.codePointCount(0, n.length()) <= MAX_NAME) {
            return n;
        }
        return n.substring(0, n.offsetByCodePoints(0, MAX_NAME));
    }

    private static String mediaType(JsonNode node, String... keys) {
        String t = textOf(node, keys);
        return t != null && MEDIA_TYPE.matcher(t).matches() ? t : null;
    }

    /** Text on one line (control characters become spaces), or null when blank or not text. */
    private static String words(JsonNode value) {
        if (value == null || !value.isTextual()) {
            return null;
        }
        String t = CONTROL.matcher(value.asText()).replaceAll(" ").strip();
        return t.isEmpty() ? null : t;
    }

    private static String egress(Part p) {
        return switch (p.kind()) {
            case TEXT, WITHHELD -> p.text();
            case DATA -> canonical(p.data());
            case FILE_URI -> p.name() != null ? p.name() + " " + p.uri() : p.uri();
            case FILE_TEXT -> p.name() != null ? p.name() + "\n" + p.text() : p.text();
        };
    }

    private static String canonical(JsonNode data) {
        try {
            return Rfc8785.text(data);
        } catch (RuntimeException e) {
            return data.toString();
        }
    }

    private static void add(List<String> out, String s) {
        if (s != null && !s.isEmpty()) {
            out.add(s);
        }
    }

    /** The reply's passed-on inline file bytes so far. */
    static final class Budget {
        private long used;

        boolean fits(long bytes) {
            return used + bytes <= MAX_INLINE_TOTAL;
        }

        void take(long bytes) {
            used += bytes;
        }
    }
}
