package com.ws.wsAgenticSecurityGateway.intent.support;

import com.ws.wsAgenticSecurityGateway.intent.capture.ReadingMapper;
import com.ws.wsAgenticSecurityGateway.intent.model.CaptureInfo;
import com.ws.wsAgenticSecurityGateway.intent.model.CaptureMethod;
import com.ws.wsAgenticSecurityGateway.intent.model.Clause;
import com.ws.wsAgenticSecurityGateway.intent.model.OfferCause;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredTask;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskEnvelope;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskMode;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSlot;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSpec;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskTarget;
import com.ws.wsAgenticSecurityGateway.intent.service.CanonicalJson;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/**
 * Builders for the task records, so a test names what it means ("an order for 10 TSLA, sent to me") instead of
 * spelling out positional constructors. The records are positional and will grow as the engine becomes generic; a
 * test built here changes in one place, not at every {@code new TaskSpec(...)}.
 *
 * <p>Two kinds of span: without {@link SpecBuilder#words(String)} every value gets a dummy span {@code (0, length)},
 * which is enough for tests that mock the task store. With words, every value must appear in them and gets its real
 * span (found case-insensitively), which the real task store checks. A mapped company is the exception: it is found,
 * and spanned, by the name it was mapped from.
 *
 * <p>The literals are the ones the intent tests already share (tenant, person, IdP, front door). Status words are
 * spelled out because the store's own constants are package-private.
 */
public final class TaskFixtures {

    public static final String TENANT = "amitdev.local";
    public static final String SUB = "person-sub";
    public static final String IDP = "http://localhost:8180/realms/ws-gateway";
    public static final String EMAIL = "person@example.com";
    public static final String USERNAME = "person";
    public static final String FRONT_DOOR = "agent-console";
    public static final String TURN = "turn-1";

    public static final String ACTIVE = "ACTIVE";
    public static final String STOPPED = "STOPPED";
    public static final String REVOKED = "REVOKED";

    /** The version of the capture checks that every task records today. */
    public static final String VALIDATOR = "validator-v7";

    private TaskFixtures() {
    }

    // ── Capture ──────────────────────────────────────────────────────────────────────────────────────────

    /** A task the local model wrote. */
    public static CaptureInfo modelCapture() {
        return new CaptureInfo(CaptureMethod.MODEL, null, "m", "h", "p", "v");
    }

    /** A task written by the fallback, for this reason (the model was down, timed out, answered badly...). */
    public static CaptureInfo fallbackCapture(String cause) {
        return new CaptureInfo(CaptureMethod.FALLBACK, cause, "m", "h", "p", VALIDATOR);
    }

    // ── Values ───────────────────────────────────────────────────────────────────────────────────────────

    /** A company the person named, with a dummy span. */
    public static TaskTarget target(String value) {
        return new TaskTarget(value, 0, Math.max(1, value.length()), TaskTarget.Provenance.LITERAL);
    }

    /** A slot (side, quantity, recipient) with a dummy span. */
    public static TaskSlot slot(String value) {
        return new TaskSlot(value, 0, Math.max(1, value.length()));
    }

    // ── Specs ────────────────────────────────────────────────────────────────────────────────────────────

    /** Research about these companies: look-ups only. */
    public static SpecBuilder research(String... targets) {
        return new SpecBuilder(TaskMode.READ).targets(targets);
    }

    /** An order: buy or sell this many of one company. */
    public static SpecBuilder order(String target, String side, String quantity) {
        return new SpecBuilder(TaskMode.WRITE).targets(target).side(side).quantity(quantity);
    }

    /**
     * What the gateway records when capture failed: research, open, nothing named, no send. Built the way the
     * capture service builds it.
     */
    public static TaskSpec fallback(String cause) {
        return ReadingMapper.notRead(fallbackCapture(cause));
    }

    /**
     * A request record built the way today's reader writes it (build order step 64): one read or change part with every
     * named value, and a send part when a send was asked. {@code open} becomes the reason the reader would give: nothing
     * named, or values referred to without being named.
     */
    public static TaskSpec spec(TaskMode mode, boolean open, List<TaskTarget> targets, TaskSlot direction,
                                TaskSlot quantity, boolean sendAsked, TaskSlot recipient, CaptureInfo capture) {
        return spec(mode, open, targets, direction, quantity, sendAsked, recipient, capture, List.of());
    }

    /** As above, with the amounts of money the words name (build order steps 64 and 66). */
    public static TaskSpec spec(TaskMode mode, boolean open, List<TaskTarget> targets, TaskSlot direction,
                                TaskSlot quantity, boolean sendAsked, TaskSlot recipient, CaptureInfo capture,
                                List<com.ws.wsAgenticSecurityGateway.intent.model.Money> ceilings) {
        if (capture != null && capture.method() == CaptureMethod.FALLBACK) {
            return ReadingMapper.notRead(capture);
        }
        Set<OfferCause> offer = EnumSet.noneOf(OfferCause.class);
        if (open) {
            offer.add(targets == null || targets.isEmpty() ? OfferCause.NOTHING_NAMED : OfferCause.UNNAMED);
        }
        return ReadingMapper.map(new ReadingMapper.Reading(mode, targets == null ? List.of() : targets,
                direction, quantity, sendAsked, recipient, offer, ceilings == null ? List.of() : ceilings), Map.of(),
                capture);
    }

    private static final Set<String> DIGESTS = Set.of("mac", "argsMac", "pdpMac", "s256");
    private static final Set<String> TIMES = Set.of("iat", "exp");
    private static final java.util.regex.Pattern UUID_SHAPE =
            java.util.regex.Pattern.compile("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}");

    /**
     * The values a stored record carries that a person could read: every text and number in it, except its digests
     * (random letters, which may spell anything), its ids and its times. A record that must never keep a call's values
     * is checked against these, so a digest that happens to spell "BUY" can't fail the check.
     */
    public static List<String> readableValues(String json) {
        try {
            List<String> out = new ArrayList<>();
            collect(new ObjectMapper().readTree(json), null, out);
            return out;
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    private static void collect(JsonNode node, String field, List<String> out) {
        if (node == null || node.isNull()) {
            return;
        }
        if (node.isObject()) {
            node.fields().forEachRemaining(e -> collect(e.getValue(), e.getKey(), out));
        } else if (node.isArray()) {
            node.forEach(n -> collect(n, field, out));
        } else if (!DIGESTS.contains(field) && !(TIMES.contains(field) && node.isNumber())
                && !UUID_SHAPE.matcher(node.asText()).matches()) {
            out.add(node.asText());
        }
    }

    /**
     * Build order step 86: the same request, whose words also ask for data about no one value: its read part keeps
     * {@code scope} as what it covers (a request that only changes something gains a read part for it), as the reader
     * writes it.
     */
    public static TaskSpec wide(TaskSpec spec, TaskSlot scope) {
        List<Clause> out = new ArrayList<>();
        boolean kept = false;
        for (Clause c : spec.clauses()) {
            if (!kept && c.effect() == Clause.Effect.READ && c.polarity() == Clause.Polarity.DO) {
                out.add(new Clause(c.action(), c.effect(), c.polarity(), c.mood(), c.targets(), c.direction(),
                        c.amount(), c.quantity(), c.date(), c.newValues(), c.recipients(), c.audience(), scope,
                        c.conditions()));
                kept = true;
            } else {
                out.add(c);
            }
        }
        if (!kept) {
            out.add(new Clause(null, Clause.Effect.READ, Clause.Polarity.DO, Clause.Mood.PLAIN, List.of(), null, null,
                    null, null, List.of(), List.of(), null, scope));
        }
        return new TaskSpec(List.copyOf(out), spec.excluded(), spec.ceilings(), spec.offer(), spec.capture(),
                spec.earlier(), spec.unmatched());
    }

    /** The same request, whose change is for at most this many, as the reader writes "up to 10". */
    public static TaskSpec upTo(TaskSpec spec, TaskSlot most) {
        return new TaskSpec(spec.clauses().stream().map(c -> c.effect() != Clause.Effect.CHANGE ? c
                : new Clause(c.action(), c.effect(), c.polarity(), c.mood(), c.targets(), c.direction(), c.amount(),
                null, c.date(), c.newValues(), c.recipients(), c.audience(), c.scope(), c.conditions(), most))
                .toList(), spec.excluded(), spec.ceilings(), spec.offer(), spec.capture(), spec.earlier(),
                spec.unmatched());
    }

    /** A task the person typed, as words plus what was understood from them. */
    public static final class SpecBuilder {
        private final TaskMode mode;
        private boolean open;
        private final List<String> targets = new ArrayList<>();
        private final List<TaskTarget.Provenance> provenance = new ArrayList<>();
        /** What each target's span covers: the value itself, or for a mapped company the name it came from. */
        private final List<String> spanned = new ArrayList<>();
        private String side;
        private String quantity;
        private String most;
        private boolean sendAsked;
        private String recipient;
        private CaptureInfo capture = modelCapture();
        private String words;
        private List<com.ws.wsAgenticSecurityGateway.intent.model.Money> ceilings = List.of();
        private String scope;

        private SpecBuilder(TaskMode mode) {
            this.mode = mode;
        }

        public SpecBuilder targets(String... values) {
            for (String v : values) {
                targets.add(v);
                provenance.add(TaskTarget.Provenance.LITERAL);
                spanned.add(v);
            }
            return this;
        }

        /**
         * A company the model mapped from a name: {@code mapped("TSLA", "Tesla")}. Its span is the name's, so with
         * words the name (not the value) must appear in them.
         */
        public SpecBuilder mapped(String value, String name) {
            targets.add(value);
            provenance.add(TaskTarget.Provenance.MAPPED);
            spanned.add(name);
            return this;
        }

        public SpecBuilder open() {
            this.open = true;
            return this;
        }

        public SpecBuilder side(String value) {
            this.side = value;
            return this;
        }

        public SpecBuilder quantity(String value) {
            this.quantity = value;
            return this;
        }

        /** The person set a limit and no exact number: "up to 10". */
        public SpecBuilder upTo(String value) {
            this.quantity = null;
            this.most = value;
            return this;
        }

        /** The person asked to send the result; {@code to} may be null (no one named). */
        public SpecBuilder send(String to) {
            this.sendAsked = true;
            this.recipient = to;
            return this;
        }

        public SpecBuilder capture(CaptureInfo info) {
            this.capture = info;
            return this;
        }

        /** The amounts of money the words name, each the most the request may move (build order steps 64 and 66). */
        public SpecBuilder ceilings(List<com.ws.wsAgenticSecurityGateway.intent.model.Money> amounts) {
            this.ceilings = amounts == null ? List.of() : List.copyOf(amounts);
            return this;
        }

        /**
         * Build order step 86: the words also ask for data about no one value ("the whole market"), which the request's
         * read part keeps as what it covers.
         */
        public SpecBuilder wide(String words) {
            this.scope = words;
            return this;
        }

        /** Give every value its real span in these words (the real task store checks spans). */
        public SpecBuilder words(String words) {
            this.words = words;
            return this;
        }

        public TaskSpec build() {
            List<TaskTarget> built = new ArrayList<>();
            for (int i = 0; i < targets.size(); i++) {
                int[] span = span(spanned.get(i));
                built.add(new TaskTarget(targets.get(i), span[0], span[1], provenance.get(i)));
            }
            TaskSpec spec = spec(mode, open, List.copyOf(built), slotOf(side), slotOf(quantity), sendAsked,
                    slotOf(recipient), capture, ceilings);
            spec = most == null ? spec : TaskFixtures.upTo(spec, slotOf(most));
            return scope == null ? spec : TaskFixtures.wide(spec, slotOf(scope));
        }

        private TaskSlot slotOf(String value) {
            if (value == null) {
                return null;
            }
            int[] span = span(value);
            return new TaskSlot(value, span[0], span[1]);
        }

        private int[] span(String value) {
            if (words == null) {
                return new int[] {0, Math.max(1, value.length())};
            }
            int at = words.toLowerCase(Locale.ROOT).indexOf(value.toLowerCase(Locale.ROOT));
            if (at < 0) {
                throw new IllegalArgumentException("'" + value + "' isn't in the words: " + words);
            }
            return new int[] {at, at + value.length()};
        }
    }

    // ── Envelopes and stored tasks ───────────────────────────────────────────────────────────────────────

    /** The sealed task for this spec, owned by the shared test person, valid for 15 minutes from now. */
    public static EnvelopeBuilder envelope(UUID id, TaskSpec spec) {
        return new EnvelopeBuilder(id, spec);
    }

    /** A stored, active task. */
    public static StoredTask stored(TaskEnvelope env) {
        return stored(env, ACTIVE);
    }

    public static StoredTask stored(TaskEnvelope env, String status) {
        return new StoredTask(UUID.fromString(env.id()), env, status, "trace-1");
    }

    public static final class EnvelopeBuilder {
        private final UUID id;
        private final TaskSpec spec;
        private String tenant = TENANT;
        private String sub = SUB;
        private String idp = IDP;
        private String azp = FRONT_DOOR;
        private String email = EMAIL;
        private String turnId = TURN;
        private String wordsS256 = "w";
        private long exp = Instant.now().getEpochSecond() + 900;
        private long iat = exp - 900;

        private EnvelopeBuilder(UUID id, TaskSpec spec) {
            this.id = id;
            this.spec = spec;
        }

        public EnvelopeBuilder tenant(String value) {
            this.tenant = value;
            return this;
        }

        public EnvelopeBuilder owner(String sub, String idp) {
            this.sub = sub;
            this.idp = idp;
            return this;
        }

        public EnvelopeBuilder frontDoor(String value) {
            this.azp = value;
            return this;
        }

        /** The owner's email, or null when the IdP gave none. */
        public EnvelopeBuilder email(String value) {
            this.email = value;
            return this;
        }

        public EnvelopeBuilder turn(String value) {
            this.turnId = value;
            return this;
        }

        /** Seal the fingerprint of these words, as the store does. */
        public EnvelopeBuilder words(String words) {
            this.wordsS256 = CanonicalJson.s256(words);
            return this;
        }

        /** Created and ending at these epoch seconds. */
        public EnvelopeBuilder times(long iat, long exp) {
            this.iat = iat;
            this.exp = exp;
            return this;
        }

        /** The task store's format since build order step 64. */
        public static final int FORMAT = 2;

        public TaskEnvelope build() {
            return new TaskEnvelope(FORMAT, id.toString(), tenant, new TaskEnvelope.Owner(sub, idp, azp, email), turnId,
                    wordsS256, spec, iat, exp);
        }
    }
}
