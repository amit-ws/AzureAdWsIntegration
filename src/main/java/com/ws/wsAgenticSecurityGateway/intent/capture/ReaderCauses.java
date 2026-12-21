package com.ws.wsAgenticSecurityGateway.intent.capture;

import java.util.List;
import java.util.Map;

/**
 * Plain names for why the request reader (the local model that reads the person's message) couldn't be used, and why
 * a message got no request at all (build order step 19). The capture causes stay as the gateway records them; screens
 * only ever get these names.
 *
 * <p><b>For the person</b> (their own chat), the reasons a request fell back to the safe defaults, each with
 * different advice:
 * <ul>
 *   <li>{@value #READER_UNAVAILABLE}: the reader isn't there or failed. Sending the message again won't help until it
 *       is back.</li>
 *   <li>{@value #READER_SLOW}: it didn't answer in time. Sending again may work.</li>
 *   <li>{@value #UNSURE}: it answered but couldn't tell what was asked. The same words read the same way again, so
 *       only rewording helps.</li>
 *   <li>{@value #NOTHING_TYPED} (build order step 74): nothing in the message was typed, or the app didn't say what
 *       was. Pasted text is read as information only, so only typing what they want done helps.</li>
 * </ul>
 * and the reasons a message got no request: {@value #TOO_MANY_MESSAGES}, {@value #CHECKS_OFF}, {@value #NOT_SAVED},
 * {@value #NOTHING_TO_FINISH} and {@value #EARLIER_RUNNING}.
 *
 * <p><b>For admins</b>, a finer reason per fallback, for the Request reader card.
 */
public final class ReaderCauses {

    /**
     * The reader isn't running, can't be reached, runs another model than approved (by its name, or since build order
     * step 76 by its file), its model file couldn't be checked, or it failed.
     */
    public static final String READER_UNAVAILABLE = "reader-unavailable";
    /** The reader didn't answer within the time allowed. */
    public static final String READER_SLOW = "reader-slow";
    /** The reader answered, but couldn't tell what was asked (or its answer didn't fit). */
    public static final String UNSURE = "unsure";
    /**
     * Build order step 45: the app the person used has no request form in force for what they asked (its config pack
     * isn't approved, or that part of it is suspended). Sending again won't help until an admin sets it up.
     */
    public static final String NOT_SET_UP = "not-set-up";

    /** The capture cause for a request the door's config pack has no form in force for (build order step 45). */
    public static final String NO_FORM_CAUSE = "no-request-form";
    /**
     * Build order step 77: the capture cause for a request at a door whose generated request form can't be used (the
     * reader's server wouldn't enforce all of it). The reader isn't asked; an admin sees the form's problems on the
     * door's Request form tab.
     */
    public static final String FORM_UNUSABLE_CAUSE = "form-unusable";

    /**
     * Build order step 76: the capture cause for a read whose reader loaded another model file than the approved one
     * (its fingerprint differs from the pinned file's), whatever name it runs under. The model isn't asked.
     */
    public static final String FILE_MISMATCH_CAUSE = "model-file-mismatch";
    /**
     * Build order step 76: the capture cause for a read whose reader's model file couldn't be checked (the reader
     * doesn't say which file it loaded, the gateway can't read that file, or it changed while being measured). The
     * answer, if any, isn't used.
     */
    public static final String FILE_UNCHECKED_CAUSE = "model-file-unchecked";

    /**
     * Build order step 74: the person's message had nothing typed in it, or the app they used didn't say what was (no
     * marks, or marks that couldn't be read). Pasted text is read as information only, so nothing in the message could
     * be taken as asked; typing what they want done helps.
     */
    public static final String NOTHING_TYPED = "nothing-typed";
    /** The capture cause for a message the app marked as having nothing typed in it (build order step 74). */
    public static final String NOTHING_TYPED_CAUSE = "nothing-typed";
    /** The capture cause for a message the app sent without marks of what was typed (build order step 74). */
    public static final String NOT_MARKED_CAUSE = "not-marked";
    /** The capture cause for a message whose marks of what was typed couldn't be read (build order step 74). */
    public static final String MARKS_UNREADABLE_CAUSE = "marks-unreadable";

    /**
     * The capture causes that say nothing about the reader's health: the reader wasn't asked, because the door had no
     * form for the request or because nothing in the message was typed.
     */
    public static final java.util.Set<String> NOT_THE_READER = java.util.Set.of(NO_FORM_CAUSE, FORM_UNUSABLE_CAUSE,
            NOTHING_TYPED_CAUSE, NOT_MARKED_CAUSE, MARKS_UNREADABLE_CAUSE);

    /** The person sent more new messages in a minute than the limit allows. */
    public static final String TOO_MANY_MESSAGES = "too-many-messages";
    /** The message took a step while the checks were off, and they were switched on before it finished. */
    public static final String CHECKS_OFF = "checks-off";
    /** The request couldn't be saved. */
    public static final String NOT_SAVED = "not-saved";
    /**
     * Build order step 71: the person asked to finish an answer, but no result of an action they approved is kept for
     * that request any more (its time ran out, or the answer was already finished with it).
     */
    public static final String NOTHING_TO_FINISH = "nothing-to-finish";
    /**
     * Build order step 73: at a door that takes one request at a time, the person sent a new message while a step of
     * the answer to their earlier message in the same conversation was still under way. Sending it again once that
     * answer ends works.
     */
    public static final String EARLIER_RUNNING = "earlier-running";

    /** The reasons a message can get no request, as stored with its run. */
    public static final List<String> NO_REQUEST = List.of(TOO_MANY_MESSAGES, CHECKS_OFF, NOT_SAVED, NOTHING_TO_FINISH,
            EARLIER_RUNNING);

    /** An admin's reason for a fallback: a stable code and its plain label. */
    public record Reason(String code, String label) {
    }

    static final Reason UNAVAILABLE = new Reason("unavailable", "Reader unavailable");
    static final Reason WRONG_MODEL = new Reason("wrong-model", "The reader ran another model");
    /** Build order step 76: the reader loaded another model file than the approved one. */
    static final Reason WRONG_FILE = new Reason("wrong-file", "The reader ran another model file");
    /** Build order step 76: the reader's model file couldn't be checked. */
    static final Reason FILE_UNCHECKED = new Reason("file-unchecked", "The reader's model file couldn't be checked");
    static final Reason ERROR = new Reason("error", "The reader failed");
    static final Reason SLOW = new Reason("slow", "Too slow");
    static final Reason DIDNT_FIT = new Reason("didnt-fit", "Its answer didn't fit");
    static final Reason COULDNT_TELL = new Reason("unsure", "Couldn't tell what was asked");
    static final Reason NO_FORM = new Reason("no-form", "No request form in force at the door");
    /** Build order step 77: the door's request form can't be used. */
    static final Reason FORM_UNUSABLE = new Reason("form-unusable", "The door's request form can't be used");
    /** Build order step 74: nothing in the message was typed. */
    static final Reason NOTHING_TYPED_REASON = new Reason("nothing-typed", "Nothing in the message was typed");
    /** Build order step 74: the app sent no marks of what was typed, or marks that couldn't be read. */
    static final Reason NOT_MARKED = new Reason("not-marked", "The app didn't say what was typed");
    static final Reason OTHER = new Reason("other", "Other");

    /** Every admin reason, in the order the card lists them. */
    public static final List<Reason> REASONS = List.of(UNAVAILABLE, WRONG_MODEL, WRONG_FILE, FILE_UNCHECKED, ERROR,
            SLOW, DIDNT_FIT, COULDNT_TELL, NO_FORM, FORM_UNUSABLE, NOTHING_TYPED_REASON, NOT_MARKED, OTHER);

    private static final Map<String, Reason> BY_CAUSE = Map.ofEntries(
            Map.entry("model-down", UNAVAILABLE),
            Map.entry("not-configured", UNAVAILABLE),
            Map.entry("interrupted", UNAVAILABLE),
            Map.entry("model-mismatch", WRONG_MODEL),
            Map.entry(FILE_MISMATCH_CAUSE, WRONG_FILE),
            Map.entry(FILE_UNCHECKED_CAUSE, FILE_UNCHECKED),
            Map.entry("model-error", ERROR),
            Map.entry("timeout", SLOW),
            Map.entry("invalid-output", DIDNT_FIT),
            Map.entry("unsure", COULDNT_TELL),
            Map.entry(NO_FORM_CAUSE, NO_FORM),
            Map.entry(FORM_UNUSABLE_CAUSE, FORM_UNUSABLE),
            Map.entry(NOTHING_TYPED_CAUSE, NOTHING_TYPED_REASON),
            Map.entry(NOT_MARKED_CAUSE, NOT_MARKED),
            Map.entry(MARKS_UNREADABLE_CAUSE, NOT_MARKED));

    private ReaderCauses() {
    }

    /** The admin's reason for a recorded capture cause; {@link #OTHER} for one this version doesn't know. */
    public static Reason reason(String captureCause) {
        Reason r = captureCause == null ? null : BY_CAUSE.get(captureCause);
        return r != null ? r : OTHER;
    }

    /**
     * The person's reason for a recorded capture cause. A cause this version doesn't know reads as {@link #UNSURE},
     * the wording every fallback had before.
     */
    public static String forPerson(String captureCause) {
        Reason r = reason(captureCause);
        if (r == UNAVAILABLE || r == WRONG_MODEL || r == WRONG_FILE || r == FILE_UNCHECKED || r == ERROR) {
            return READER_UNAVAILABLE;
        }
        if (r == NO_FORM || r == FORM_UNUSABLE) {
            return NOT_SET_UP;
        }
        if (r == NOTHING_TYPED_REASON || r == NOT_MARKED) {
            return NOTHING_TYPED;
        }
        return r == SLOW ? READER_SLOW : UNSURE;
    }

    /** Whether a capture cause means the reader couldn't be reached at all (not just slow, failed or unsure). */
    static boolean unreachable(String captureCause) {
        return "model-down".equals(captureCause) || "not-configured".equals(captureCause);
    }
}
