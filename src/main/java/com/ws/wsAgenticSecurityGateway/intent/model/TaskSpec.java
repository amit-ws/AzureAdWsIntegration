package com.ws.wsAgenticSecurityGateway.intent.model;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonIgnore;
import com.fasterxml.jackson.annotation.JsonInclude;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * The typed request (format 2, build order step 64): what the person asked for, written once from their words and then
 * checked against every step. It holds no instructions, only facts the rules compare with: each part of the request
 * with its values ({@link Clause}), the values the person excluded, the amounts the request may not go above, and why it
 * may offer to add values it doesn't name.
 *
 * <p>Until each step is matched to one part (engine plan M14), the checks read the request through the views below,
 * which give exactly what the request said before parts existed: so every decision stays the same.
 *
 * @param clauses  each part of the request; none for a request that couldn't be read
 * @param excluded the values the person excluded; a step carrying one never passes (build order step 67)
 * @param ceilings the amounts of money the words name, kept as the most the request may move
 * @param offer    why the request may reach values it doesn't name, each once; empty when it may not
 * @param capture  how this request was written
 * @param found    build order step 98: the recipients a directory tool found for names the person wrote, each with the
 *                 name it was found for
 * @param earlier  build order step 75: the values the person typed in their earlier messages of the same conversation
 *                 at the same door, newest first, as context only: the request never asks for them, and a change or a
 *                 send that would use one is restated on a card ({@link EarlierValue}); since build order step 113 also
 *                 the values their answers brought back and who their sends went to; left out of the stored request
 *                 when there are none, so a request with none is stored as before
 * @param plan     build order step 114: the steps the person must fill in and confirm before the request runs
 *                 anything; null, and left out of the stored request, when it needs none
 */
public record TaskSpec(
        List<Clause> clauses,
        List<ExcludedValue> excluded,
        List<Money> ceilings,
        List<OfferCause> offer,
        CaptureInfo capture,
        @JsonInclude(JsonInclude.Include.NON_EMPTY) List<EarlierValue> earlier,
        @JsonInclude(JsonInclude.Include.NON_EMPTY) List<TaskSlot> unmatched,
        @JsonInclude(JsonInclude.Include.NON_EMPTY) List<Found> found,
        @JsonInclude(JsonInclude.Include.NON_NULL) RequestPlan plan) {

    /**
     * Build order step 98: a recipient a directory tool found for a name the person wrote.
     *
     * @param name    the name as the person wrote it ("the finance team")
     * @param address the address the directory answered with for it
     */
    public record Found(String name, String address) {
    }

    /** The record's own constructor reads a stored request: the shorter ones are for code, never for stored bytes. */
    @JsonCreator
    public TaskSpec {
    }

    /** A request with no plan to confirm (every request before build order step 114). */
    public TaskSpec(List<Clause> clauses, List<ExcludedValue> excluded, List<Money> ceilings, List<OfferCause> offer,
                    CaptureInfo capture, List<EarlierValue> earlier, List<TaskSlot> unmatched, List<Found> found) {
        this(clauses, excluded, ceilings, offer, capture, earlier, unmatched, found, null);
    }

    /** A request with no recipient found in a directory (every request before build order step 98). */
    public TaskSpec(List<Clause> clauses, List<ExcludedValue> excluded, List<Money> ceilings, List<OfferCause> offer,
                    CaptureInfo capture, List<EarlierValue> earlier, List<TaskSlot> unmatched) {
        this(clauses, excluded, ceilings, offer, capture, earlier, unmatched, null);
    }

    /** A request with no earlier values (every request before build order step 75). */
    public TaskSpec(List<Clause> clauses, List<ExcludedValue> excluded, List<Money> ceilings, List<OfferCause> offer,
                    CaptureInfo capture) {
        this(clauses, excluded, ceilings, offer, capture, null, null);
    }

    /** A request with no names left unmatched (every request before build order step 78). */
    public TaskSpec(List<Clause> clauses, List<ExcludedValue> excluded, List<Money> ceilings, List<OfferCause> offer,
                    CaptureInfo capture, List<EarlierValue> earlier) {
        this(clauses, excluded, ceilings, offer, capture, earlier, null);
    }

    /** The same request with these earlier values as its context (build order step 75). */
    public TaskSpec withEarlier(List<EarlierValue> values) {
        return new TaskSpec(clauses, excluded, ceilings, offer, capture,
                values == null || values.isEmpty() ? null : List.copyOf(values), unmatched, found, plan);
    }

    /** The same request, which runs nothing until the person confirms this plan (build order step 114). */
    public TaskSpec withPlan(RequestPlan steps) {
        return new TaskSpec(clauses, excluded, ceilings, offer, capture, earlier, unmatched, found, steps);
    }

    /**
     * The same request with the names the person typed that no approved alias matched (build order step 78): each
     * where it is in the words. The request took no value from them; a card that asks to add a value says so.
     */
    public TaskSpec withUnmatched(List<TaskSlot> names) {
        return new TaskSpec(clauses, excluded, ceilings, offer, capture, earlier,
                names == null || names.isEmpty() ? null : List.copyOf(names), found, plan);
    }

    /**
     * Build order step 98: the same request with a recipient the tenant's directory found for a name the person wrote
     * (the slot keeps the address, where the name is in their words), on each send part that had none.
     */
    public TaskSpec withFoundRecipient(String name, TaskSlot found) {
        if (name == null || name.isBlank() || found == null || clauses == null) {
            return this;
        }
        List<Clause> parts = new java.util.ArrayList<>(clauses.size());
        for (Clause c : clauses) {
            boolean open = c != null && c.effect() == Clause.Effect.SEND
                    && (c.recipients() == null || c.recipients().isEmpty());
            parts.add(open ? c.withRecipients(List.of(found)) : c);
        }
        List<Found> all = new ArrayList<>(this.found == null ? List.of() : this.found);
        Found one = new Found(name.strip(), found.value());
        if (!all.contains(one)) {
            all.add(one);
        }
        return new TaskSpec(List.copyOf(parts), excluded, ceilings, offer, capture, earlier, unmatched,
                List.copyOf(all), plan);
    }

    /**
     * Build order step 98: the recipients a directory tool found for names the person wrote, which the request names as
     * theirs, each once; never null.
     */
    @JsonIgnore
    public List<String> foundRecipients() {
        if (found == null) {
            return List.of();
        }
        Set<String> out = new LinkedHashSet<>();
        for (Found f : found) {
            if (f != null && f.address() != null) {
                out.add(f.address());
            }
        }
        return List.copyOf(out);
    }

    /**
     * Build order step 98: whether a directory tool found a recipient for this name, written as the person wrote it or
     * with case, spacing, a leading "the" or a closing stop told apart ("Finance team" for "the finance team").
     */
    public boolean foundFor(String name) {
        String key = nameKey(name);
        if (key == null || found == null) {
            return false;
        }
        for (Found f : found) {
            if (f != null && key.equals(nameKey(f.name()))) {
                return true;
            }
        }
        return false;
    }

    /** A name for comparing: lower case, single spaces, no leading "the" and no closing stop; null for none. */
    static String nameKey(String name) {
        if (name == null) {
            return null;
        }
        String key = java.text.Normalizer.normalize(name, java.text.Normalizer.Form.NFKC)
                .toLowerCase(java.util.Locale.ROOT).replaceAll("\\s+", " ").strip();
        while (!key.isEmpty() && ".!?,;:".indexOf(key.charAt(key.length() - 1)) >= 0) {
            key = key.substring(0, key.length() - 1).strip();
        }
        if (key.startsWith("the ")) {
            key = key.substring(4).strip();
        }
        return key.isEmpty() ? null : key;
    }

    /** The names the person typed that no approved alias matched, never null (build order step 78). */
    @JsonIgnore
    public List<TaskSlot> unmatchedNames() {
        return unmatched == null ? List.of() : unmatched;
    }

    /** Every earlier value, never null (build order step 75): what requests were about, and who sends went to. */
    @JsonIgnore
    public List<EarlierValue> earlierValues() {
        return earlier == null ? List.of() : earlier;
    }

    /** The earlier values a request was about, typed or come back in an answer, never null (build order step 113). */
    @JsonIgnore
    public List<EarlierValue> earlierTargets() {
        return earlierValues().stream().filter(e -> e != null && !e.recipient()).toList();
    }

    /** Who the person's earlier sends in the conversation went to, never null (build order step 113). */
    @JsonIgnore
    public List<EarlierValue> earlierRecipients() {
        return earlierValues().stream().filter(e -> e != null && e.recipient()).toList();
    }

    /**
     * Build order step 113: whether the request leaves what it is about open, so the person must be asked what they
     * mean: it names nothing, or points at something it doesn't name ("cancel it"), and names nothing the app
     * couldn't read ("cancel Acme" means Acme, never something said before).
     */
    @JsonIgnore
    public boolean leavesOpen() {
        return offer != null && (offer.contains(OfferCause.UNNAMED) || offer.contains(OfferCause.NOTHING_NAMED))
                && !offer.contains(OfferCause.DROPPED) && !offer.contains(OfferCause.NOT_READ);
    }

    /**
     * Whether the request changes something: a part asks for a change to be done. One asked not to be done changes
     * nothing.
     */
    @JsonIgnore
    public TaskMode mode() {
        return first(Clause.Effect.CHANGE) != null ? TaskMode.WRITE : TaskMode.READ;
    }

    /** Whether the request asks for something to be sent. */
    @JsonIgnore
    public boolean sendAsked() {
        return first(Clause.Effect.SEND) != null;
    }

    /**
     * Whether the request may reach values it doesn't name: today its reads of unnamed values run up to the door's open
     * room, from the engine plan's M10 they ask with one card. Never a change or a send.
     */
    @JsonIgnore
    public boolean mayOffer() {
        return offer != null && !offer.isEmpty();
    }

    /**
     * Every value the request names in a part asked to be done, once each, in the order its parts name them. A value
     * named only in a part asked not to be done ("don't cancel BA117") is not one the request asks for (build order step
     * 67).
     */
    @JsonIgnore
    public List<TaskTarget> targets() {
        Set<TaskTarget> all = new LinkedHashSet<>();
        if (clauses != null) {
            for (Clause c : clauses) {
                if (c != null && c.asked() && c.targets() != null) {
                    all.addAll(c.targets());
                }
            }
        }
        return List.copyOf(all);
    }

    /** The parts asked not to be done (build order step 67), in order. */
    @JsonIgnore
    public List<Clause> notToDo() {
        List<Clause> out = new ArrayList<>();
        if (clauses != null) {
            for (Clause c : clauses) {
                if (c != null && c.polarity() == Clause.Polarity.DO_NOT) {
                    out.add(c);
                }
            }
        }
        return out;
    }

    /** Which way the request's change goes, when it says. */
    @JsonIgnore
    public TaskSlot direction() {
        Clause c = first(Clause.Effect.CHANGE);
        return c != null ? c.direction() : null;
    }

    /** How many the request's change is for, when it says. */
    @JsonIgnore
    public TaskSlot quantity() {
        Clause c = first(Clause.Effect.CHANGE);
        return c != null ? c.quantity() : null;
    }

    /** The most the request's change may be for, when it says a limit and no exact number ("up to 10"). */
    @JsonIgnore
    public TaskSlot quantityMost() {
        Clause c = first(Clause.Effect.CHANGE);
        return c != null ? c.quantityMost() : null;
    }

    /** Who the request's send goes to, when it says. */
    @JsonIgnore
    public TaskSlot recipient() {
        Clause c = first(Clause.Effect.SEND);
        return c != null && c.recipients() != null && !c.recipients().isEmpty() ? c.recipients().get(0) : null;
    }

    /** Every part asked to be done, of this effect. */
    @JsonIgnore
    public List<Clause> asked(Clause.Effect effect) {
        List<Clause> out = new ArrayList<>();
        if (clauses != null) {
            for (Clause c : clauses) {
                if (c != null && c.effect() == effect && c.asked()) {
                    out.add(c);
                }
            }
        }
        return out;
    }

    /** The first part asked to be done, of this effect, or null. */
    private Clause first(Clause.Effect effect) {
        List<Clause> found = asked(effect);
        return found.isEmpty() ? null : found.get(0);
    }
}
