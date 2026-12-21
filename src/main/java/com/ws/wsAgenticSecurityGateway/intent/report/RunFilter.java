package com.ws.wsAgenticSecurityGateway.intent.report;

import com.ws.wsAgenticSecurityGateway.intent.model.TurnWords;

import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Build order step 22: what the Runs list can be narrowed to, besides its time range. Every field is optional (null =
 * any) and already checked: {@link #of} refuses a value it can't use rather than guessing.
 * <ul>
 *   <li>{@code door}: the front door the run came through;</li>
 *   <li>{@code person}: the person's sign-in subject, or their user name ignoring case;</li>
 *   <li>{@code state}: the intent state when the run started (ON, WATCH or OFF);</li>
 *   <li>{@code agent}: an agent that took a step in the run (its name, with or without the version the records add);</li>
 *   <li>{@code tool}: a tool or skill the run called, ignoring case;</li>
 *   <li>{@code outcome}: {@code stopped} (a step or the request was stopped), {@code asked} (the person was asked),
 *       {@code waiting} (a question still waits for the person), {@code watch} (Watch only would have stopped or
 *       asked) or {@code unread} (no admin has opened its report);</li>
 *   <li>{@code conversation}: the chat the run's message was sent in, as the app named it (build order step 72).</li>
 * </ul>
 */
public record RunFilter(String door, String person, String state, String agent, String tool, String outcome,
                        String conversation) {

    public static final RunFilter NONE = new RunFilter(null, null, null, null, null, null, null);

    public RunFilter(String door, String person, String state, String agent, String tool, String outcome) {
        this(door, person, state, agent, tool, outcome, null);
    }

    static final Set<String> STATES = Set.of("ON", "WATCH", "OFF");
    static final Set<String> OUTCOMES = Set.of("stopped", "asked", "waiting", "watch", "unread");
    private static final Pattern DOOR = Pattern.compile("[A-Za-z0-9][A-Za-z0-9._:-]{0,127}");
    /** Printable text without line breaks or control characters, as a name or subject is. */
    private static final Pattern NAME = Pattern.compile("[^\\p{Cntrl}]{1,200}");

    /** Only a front door, as the list read before step 22. */
    public static RunFilter door(String door) {
        return new RunFilter(door, null, null, null, null, null);
    }

    /**
     * The filters from the list's query, or empty when one can't be used: a front door that isn't a door name, a name
     * longer than 200 characters or holding control characters, or a state or outcome the list doesn't know. Blank
     * values mean any.
     */
    public static Optional<RunFilter> of(String door, String person, String state, String agent, String tool,
                                         String outcome) {
        return of(door, person, state, agent, tool, outcome, null);
    }

    /** As {@link #of(String, String, String, String, String, String)}, also by conversation (build order step 72). */
    public static Optional<RunFilter> of(String door, String person, String state, String agent, String tool,
                                         String outcome, String conversation) {
        String c = blankToNull(conversation);
        if (c != null && !TurnWords.validConversationId(c)) {
            return Optional.empty();
        }
        String d = blankToNull(door);
        String p = blankToNull(person);
        String s = blankToNull(state);
        String a = blankToNull(agent);
        String t = blankToNull(tool);
        String o = blankToNull(outcome);
        if (d != null && !DOOR.matcher(d).matches()) {
            return Optional.empty();
        }
        for (String name : new String[]{p, a, t}) {
            if (name != null && !NAME.matcher(name).matches()) {
                return Optional.empty();
            }
        }
        if (s != null) {
            s = s.toUpperCase(Locale.ROOT);
            if (!STATES.contains(s)) {
                return Optional.empty();
            }
        }
        if (o != null) {
            o = o.toLowerCase(Locale.ROOT);
            if (!OUTCOMES.contains(o)) {
                return Optional.empty();
            }
        }
        return Optional.of(new RunFilter(d, p, s, a, t, o, c));
    }

    private static String blankToNull(String value) {
        return value == null || value.isBlank() ? null : value.strip();
    }
}
