package com.ws.wsAgenticSecurityGateway.intent.capture;

import com.ws.wsAgenticSecurityGateway.intent.model.CaptureInfo;
import com.ws.wsAgenticSecurityGateway.intent.model.Clause;
import com.ws.wsAgenticSecurityGateway.intent.model.Money;
import com.ws.wsAgenticSecurityGateway.intent.model.OfferCause;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskMode;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSlot;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSpec;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskTarget;

import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Writes today's reading of a request as the request record's parts (build order step 64), until the engine plan's M12
 * reads each part itself. Today's reader gives one list of named values for the whole request, so every part it writes
 * carries all of them: a read or a change (with which way it goes and how many), and a send (with who it goes to) when
 * one was asked. Nothing it can't tell is guessed: a part is asked to be done and asked outright, and nothing is
 * excluded. Why the request may reach values it doesn't name is kept as a signal ({@link OfferCause}), never as a
 * permission to change or send.
 */
public final class LegacyFormMapper {

    /** The part of a request a door's form reads for a read, a change and a send (a config pack's form "part"). */
    public static final String READ = "read";
    public static final String CHANGE = "change";
    public static final String SEND = "send";

    /**
     * Today's reading of a request, as the reader's checks keep it.
     *
     * @param mode      read only, or a change
     * @param targets   what the person named
     * @param direction which way the change goes, or null
     * @param quantity  how many, for a change, or null
     * @param sendAsked whether a send was asked
     * @param recipient who the send goes to, or null
     * @param offer     why the request may reach values it doesn't name
     * @param ceilings  the amounts of money the words name
     */
    public record Reading(TaskMode mode, List<TaskTarget> targets, TaskSlot direction, TaskSlot quantity,
                          boolean sendAsked, TaskSlot recipient, Set<OfferCause> offer, List<Money> ceilings) {
    }

    private LegacyFormMapper() {
    }

    /**
     * The request record for today's reading.
     *
     * @param r       what was read
     * @param actions the config pack action of the door's form in force for each part ("read", "change", "send"); a
     *                part with none gets no action
     * @param capture how it was written
     */
    public static TaskSpec map(Reading r, Map<String, String> actions, CaptureInfo capture) {
        Map<String, String> a = actions == null ? Map.of() : actions;
        // A missing value means nothing, so it is left out rather than failing the whole request.
        List<TaskTarget> targets = r.targets() == null ? List.of()
                : r.targets().stream().filter(Objects::nonNull).toList();
        List<Clause> clauses = new ArrayList<>();
        if (r.mode() == TaskMode.WRITE) {
            clauses.add(new Clause(a.get(CHANGE), Clause.Effect.CHANGE, Clause.Polarity.DO, Clause.Mood.PLAIN,
                    targets, r.direction(), null, r.quantity(), null, List.of(), List.of(), null, null));
        } else {
            clauses.add(new Clause(a.get(READ), Clause.Effect.READ, Clause.Polarity.DO, Clause.Mood.PLAIN, targets,
                    null, null, null, null, List.of(), List.of(), null, null));
        }
        if (r.sendAsked()) {
            clauses.add(new Clause(a.get(SEND), Clause.Effect.SEND, Clause.Polarity.DO, Clause.Mood.PLAIN, targets,
                    null, null, null, null, List.of(),
                    r.recipient() == null ? List.of() : List.of(r.recipient()), null, null));
        }
        return new TaskSpec(List.copyOf(clauses), List.of(),
                r.ceilings() == null ? List.of() : r.ceilings().stream().filter(Objects::nonNull).toList(),
                causes(r.offer()), capture);
    }

    /** The record of a request that couldn't be read: no parts, so only the safe defaults apply. */
    public static TaskSpec notRead(CaptureInfo capture) {
        return new TaskSpec(List.of(), List.of(), List.of(), List.of(OfferCause.NOT_READ), capture);
    }

    /** Each cause once, in one fixed order, so the same reading always gives the same bytes. */
    static List<OfferCause> causes(Set<OfferCause> offer) {
        if (offer == null || offer.isEmpty()) {
            return List.of();
        }
        return List.copyOf(EnumSet.copyOf(offer));
    }
}
