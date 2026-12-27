package com.ws.wsAgenticSecurityGateway.intent.pack;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.kind.DoorKinds;
import com.ws.wsAgenticSecurityGateway.intent.kind.ValueKind;
import com.ws.wsAgenticSecurityGateway.intent.limit.DoorLimits;
import com.ws.wsAgenticSecurityGateway.intent.model.Clause;
import com.ws.wsAgenticSecurityGateway.intent.model.LabelStatus;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredLabel;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolEffect;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolLabel;
import com.ws.wsAgenticSecurityGateway.intent.service.CanonicalJson;
import com.ws.wsAgenticSecurityGateway.intent.service.WordingSamples;
import com.ws.wsAgenticSecurityGateway.intent.setup.LabelStore;
import com.ws.wsAgenticSecurityGateway.intent.wording.Wording;
import com.ws.wsAgenticSecurityGateway.intent.wording.WordingKey;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.data.domain.PageRequest;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionOperations;
import org.springframework.transaction.support.TransactionTemplate;

import java.lang.reflect.RecordComponent;
import java.time.Clock;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.BiFunction;
import java.util.function.Function;

/**
 * The tenants' config packs, per door (build order step 45). A pack is installed on a door from a shipped pack file;
 * each of its items is a draft until an admin approves it. Approving binds the item to each label it relies on as
 * that label decides then (its tool version and what the label says). An approved item is in force only while every
 * one of those labels still decides as it did:
 * <ul>
 *   <li>a label whose tool changed beyond its wording since approval (Stale, build order step 41) suspends it;</li>
 *   <li>a label that isn't approved any more suspends it;</li>
 *   <li>a label approved again with other content suspends it until an admin approves the item again;</li>
 *   <li>a label whose tool's wording alone changed still decides (step 41), so the item stays in force, flagged.</li>
 * </ul>
 * A suspended item decides nothing: what the gateway reads from a pack only ever narrows when an item stops.
 *
 * <p>Changes to one tenant's packs run one at a time ({@code pg_advisory_xact_lock}); an admin's change names the
 * item version the page showed, and a change made from an older page is refused. Every change is written to the
 * item's history and mirrored into the audit trail. The upkeep records when items stop and start deciding.
 *
 * <p>Every pack is checked by the config pack validator (build order step 46, {@link PackValidator}) before it takes
 * effect: a shipped pack with a refusal can't be installed, an item with one can't be approved, and an approved item
 * that fails a check later stops deciding. An action that moves money with no amount in its request decides only
 * while its approval that asks the person every time is in force.
 *
 * <p>What the gateway reads from a door's pack today is its request forms ({@link #forms}); the other sections are
 * stored and approved, and used by the checks as the engine plan moves each of them onto the pack.
 */
@Slf4j
@Service
public class PackStore implements org.springframework.beans.factory.SmartInitializingSingleton {

    /** How long one change may take before it is given up. */
    static final int CHANGE_TIMEOUT_SECONDS = 10;
    /** How long a tenant's items read once are used before they are read again. */
    static final long REFRESH_NANOS = 5_000_000_000L;

    // Why an approved item decides nothing: stable codes, stored and shown in plain words.
    public static final String LABEL_CHANGED = "label-changed";
    public static final String LABEL_NOT_APPROVED = "label-not-approved";
    public static final String LABEL_DIFFERENT = "label-different";
    /** It fails one of the gateway's checks (build order step 46). */
    public static final String FAILS_CHECKS = "fails-checks";
    /** It moves money with no amount, and the approval that asks the person every time isn't in force. */
    public static final String APPROVAL_NOT_IN_FORCE = "approval-not-in-force";
    /** A form that reads a part as a kind of value that isn't in force (build order step 61). */
    public static final String KIND_NOT_IN_FORCE = "kind-not-in-force";
    /** Why a plan stopped: a request form one of its steps uses isn't in force (build order step 114). */
    public static final String FORM_NOT_IN_FORCE = "form-not-in-force";

    static final String SYSTEM = "system";
    static final String DEV_ACTOR = "Automatic development setup";

    static final String NO_PACK = "There's no shipped config pack by that name.";
    static final String OTHER_PACK = "This door has the %s config pack. Remove it before installing another one.";
    static final String OTHER_VERSION = "This door has version %d of the %s config pack. A pack can't be updated in "
            + "place yet: remove it, then install version %d.";
    static final String NOT_DRAFT = "This item is already approved and in force.";
    static final String RETIRED_ITEM = "This item was removed with its pack.";
    static final String NEEDS_LABELS = "Approve the label of %s on the Intent setup page first: %s.";
    static final String NOTHING_TO_REMOVE = "This door has no config pack.";
    static final String NOTHING_TO_APPROVE = "There's nothing to approve on this door.";
    static final String BAD_REASON = "Give a reason of 10 to 500 characters.";
    static final String CANT_INSTALL = "This config pack can't be installed: the gateway's checks refuse it for what "
            + "is listed. Fix the pack's file first.";
    static final String WAITS_FOR = "Approve \"%s\" first. %s";
    static final String WAITS_TEXT = "It decides only while \"%s\" is in force, so the person is asked every time; "
            + "that approval isn't in force now.";
    static final String KIND_WAIT_REASON = "A request form reads a part of a request only while its kind of value is "
            + "in force.";
    /** The sections whose items others wait for: approved first when approving several. */
    static final Set<String> FIRST_SECTIONS = Set.of(PackSection.APPROVAL.name(), PackSection.KIND.name());
    static final String FORM_WAIT_REASON = "A plan is offered only while the request forms its steps use are in "
            + "force.";
    static final String FORM_WAITS_TEXT = "One of its steps uses the request form \"%s\", which isn't in force now, so "
            + "this plan isn't offered.";
    static final String KIND_WAITS_TEXT = "It reads a part of a request as \"%s\", which isn't in force now, so this "
            + "door doesn't read that kind of request.";
    static final String FAILS_TEXT = "It fails the gateway's checks: %s";
    // Editing a text's wording (build order step 54).
    static final String NOT_WORDING = "Only a text's wording can be edited here; the rest of a config pack comes from "
            + "its file.";
    static final String NO_EDIT = "No edit of this item is waiting for approval.";
    static final String EDIT_REFUSED = "This wording can't be saved yet.";
    // Editing a limit's number (build order step 62).
    static final String NOT_LIMIT = "Only a limit's number can be edited here; the rest of a config pack comes from "
            + "its file.";
    static final String LIMIT_REFUSED = "This limit can't be saved yet.";
    static final String LIMIT_RANGE = "The limit must be a whole number from 1 to %d, the most this gateway allows.";
    static final String LIMIT_UNREADABLE = "This limit's content can't be read, so it can't be edited. Install its "
            + "pack again.";
    static final String LIMIT_UNIT_CHANGED = "This limit is counted in %s now, but the edit counts it in %s.";
    static final String WRITE_TEXT = "Write the text: 1 to %d characters on one line.";
    static final String TEXT_TOO_LONG = "The text must be 1 to %d characters on one line.";
    static final String ONE_TOO_LONG = "The wording for one must be 1 to %d characters on one line.";
    static final String NO_ONE = "This text names no number, so it has no wording for one.";
    static final String LEAVES_OUT = "It leaves out %s, so people won't see %s.";
    static final String LEAVES_OUT_ONE = "Its wording for one leaves out %s, so people won't see %s.";
    /** The longest a text may be, as in a pack file. */
    static final int TEXT_MOST = 300;

    /** How many packs' checks of the pack alone are kept. */
    static final int KEPT_CHECKS = 64;
    /** The most doors whose words are kept worked out at once; past it they are worked out again. */
    static final int KEPT_WORDING = 256;

    /** An admin's reason: 10 to 500 characters once trimmed. */
    static boolean validReason(String reason) {
        if (reason == null) {
            return false;
        }
        int n = reason.strip().length();
        return n >= 10 && n <= 500;
    }

    static final ObjectMapper MAPPER = new ObjectMapper();
    private static final java.util.regex.Pattern CONTROL = java.util.regex.Pattern.compile("[\\p{Cntrl}]");
    private static final TypeReference<List<PackFile.Need>> NEEDS = new TypeReference<>() {
    };
    private static final TypeReference<List<Bound>> BOUNDS = new TypeReference<>() {
    };

    /**
     * One label an approved item is bound to: the tool, its public name, the tool version the label decided for, and
     * the fingerprint of what the label says (its content without the note), which must stay the same.
     */
    public record Bound(String protocol, String owner, String key, String name, String pinFormat, String pin,
                        String meaning) {
    }

    /** Where an item stands. */
    public enum State { DRAFT, IN_FORCE, SUSPENDED }

    /**
     * One label an item relies on, as it stands now.
     *
     * @param name      the tool's or skill's public name
     * @param state     plain words for where its label stands
     * @param decides   whether its label decides now
     * @param wordingChanged its label is Stale with only its tool's wording changed (still decides)
     */
    public record NeedView(String name, String state, boolean decides, boolean wordingChanged) {
    }

    /**
     * One item as an admin sees it.
     *
     * @param cause       why a suspended item decides nothing (a code), or null
     * @param causeText   the same, in plain words
     * @param canApprove  whether an admin can approve it now: the labels it needs decide, the gateway's checks refuse
     *                    nothing about it and nothing it waits for is missing (drafts, and suspended items an admin
     *                    can approve again)
     * @param flagged     plain words for an item in force whose label's tool changed only in wording, or null
     * @param checks      what the gateway's checks found about it: refusals and flags
     * @param waitsFor    the title of the first item it decides only with (its approval item, or a kind of value it
     *                    reads) while that item isn't in force, or null
     * @param waitsForKey that item's key, or null
     * @param waitsForSection that item's section, or null
     * @param dependsOn   every item it decides only with, as "SECTION/key": approving several approves them first
     */
    public record ItemView(IntentPackItemEntity row, PackSection section, State state, String cause, String causeText,
                           boolean canApprove, String flagged, List<NeedView> needs, List<PackValidator.Finding> checks,
                           String waitsFor, String waitsForKey, PackSection waitsForSection, List<String> dependsOn) {

        public ItemView {
            checks = checks == null ? List.of() : List.copyOf(checks);
            dependsOn = dependsOn == null ? List.of() : List.copyOf(dependsOn);
        }

        ItemView(IntentPackItemEntity row, PackSection section, State state, String cause, String causeText,
                 boolean canApprove, String flagged, List<NeedView> needs, List<PackValidator.Finding> checks) {
            this(row, section, state, cause, causeText, canApprove, flagged, needs, checks, null, null, null,
                    List.of());
        }

        /** The first refusal of the gateway's checks about it, or null. */
        public PackValidator.Finding refusal() {
            return checks.stream().filter(PackValidator.Finding::refuses).findFirst().orElse(null);
        }
    }

    /** A door's pack: its name and version (null when it has none) and its items, drafts and approved. */
    public record DoorPack(String door, String pack, Integer packVersion, List<ItemView> items) {

        public long count(State s) {
            return items.stream().filter(i -> i.state() == s).count();
        }
    }

    /**
     * The request forms a door's pack has in force: the parts of a request the gateway may read there.
     *
     * @param parts   the parts ("read", "change", "send") with a form in force
     * @param pack    the pack's name, or null when the door has none
     * @param actions the action of the one form in force for a part (build order step 64), by part; a part read by
     *                several forms in force has none here, since today's reader can't tell which of them a request meant
     * @param digest  the fingerprint of the door's request forms and kinds of value in force, as its config pack has
     *                them (build order step 65): the pack, and each item's section, key and body; null for a door with
     *                no pack, and when the forms weren't read from one
     */
    public record DoorForms(Set<String> parts, String pack, Map<String, String> actions, String digest,
                            List<ActionCue> cues, List<FormItem> items) {

        public static final DoorForms NONE = new DoorForms(Set.of(), null);

        public DoorForms {
            parts = parts == null ? Set.of() : Set.copyOf(parts);
            actions = actions == null ? Map.of() : Map.copyOf(actions);
            cues = cues == null ? List.of() : List.copyOf(cues);
            items = items == null ? List.of() : List.copyOf(items);
        }

        /** Forms with no pack items to build the request reader's form from (build order step 77). */
        public DoorForms(Set<String> parts, String pack, Map<String, String> actions, String digest,
                         List<ActionCue> cues) {
            this(parts, pack, actions, digest, cues, List.of());
        }

        /** Forms with no actions named. */
        public DoorForms(Set<String> parts, String pack) {
            this(parts, pack, Map.of());
        }

        /** Forms not read from a pack's items, so with no fingerprint of them. */
        public DoorForms(Set<String> parts, String pack, Map<String, String> actions) {
            this(parts, pack, actions, null);
        }

        /** Forms with no action words (build order step 67). */
        public DoorForms(Set<String> parts, String pack, Map<String, String> actions, String digest) {
            this(parts, pack, actions, digest, List.of());
        }

        public boolean has(String part) {
            return parts.contains(part);
        }

        public boolean any() {
            return !parts.isEmpty();
        }
    }

    /**
     * One item a door's config pack has in force that the request reader's form is built from (build order step 77):
     * its kinds of value, actions, request forms, example requests and limits.
     *
     * @param section the item's section
     * @param key     its key in the pack
     * @param title   its title
     * @param body    its content
     */
    public record FormItem(PackSection section, String key, String title, JsonNode body) {
    }

    /** The sections the request reader's form is built from (build order step 77). */
    static final Set<PackSection> FORM_SECTIONS = Set.of(PackSection.KIND, PackSection.ACTION, PackSection.FORM,
            PackSection.EXAMPLE, PackSection.LIMIT);

    /**
     * A word or phrase a door's config pack lists for one of its actions in force (build order step 67): what the
     * request reader's negation part reads as that action ("cancel" in "don't cancel yet"), with the action's effect and,
     * for a change that goes one way or another, the way the word asks for.
     *
     * @param phrase    the words, in lower case
     * @param effect    what the action does
     * @param direction the way the word asks for (a pack's direction code); null for none
     * @param action    the pack's action name
     */
    public record ActionCue(String phrase, Clause.Effect effect, String direction, String action) {
    }

    /** The outcome of an admin's change. */
    public sealed interface Result permits Done, Unchanged, Conflict, NotFound, Refused, Invalid, Unavailable {
    }

    /** What the admin sent can't be used, with a plain message. */
    public record Invalid(String message) implements Result {
    }

    /** It was made: these items changed (and these were skipped, with why, when approving several). */
    public record Done(List<IntentPackItemEntity> changed, Map<String, String> skipped) implements Result {
    }

    /** Nothing needed changing. */
    public record Unchanged() implements Result {
    }

    /** The item changed since the admin's page read it. */
    public record Conflict(long currentVersion) implements Result {
    }

    public record NotFound() implements Result {
    }

    /** Refused, with a plain message and, when there is more than one reason, each of them. */
    public record Refused(String message, List<String> details) implements Result {

        public Refused {
            details = details == null ? List.of() : List.copyOf(details);
        }

        public Refused(String message) {
            this(message, List.of());
        }
    }

    /** The store couldn't be written. */
    public record Unavailable() implements Result {
    }

    private record Cached(List<IntentPackItemEntity> rows, long loadedAt) {
    }

    /** A door's words, worked out from one copy of the tenant's items. */
    private record WordingFor(List<IntentPackItemEntity> rows, Wording wording) {
    }

    /** A door's kinds of value, worked out from one copy of the tenant's items (build order step 61). */
    private record KindsFor(List<IntentPackItemEntity> rows, DoorKinds kinds) {
    }

    /** A door's request limits, worked out from one copy of the tenant's items (build order step 62). */
    private record LimitsFor(List<IntentPackItemEntity> rows, Map<String, Integer> limits) {
    }

    /** A door's suggestions, worked out from one copy of the tenant's items (build order step 75). */
    private record SuggestionsFor(List<IntentPackItemEntity> rows, List<Suggestion> suggestions) {
    }

    /** A door's plans in force, for one copy of its tenant's items (build order step 114). */
    private record PlansFor(List<IntentPackItemEntity> rows, DoorPlans plans) {
    }

    /**
     * One suggestion a door's pack has in force (build order step 75): what the person's app shows under its message
     * box, and the message it fills in. A message that is its text, word for word, counts as typed.
     *
     * @param key   the item's key, which names the suggestion in records
     * @param title its title, as the app shows it
     * @param text  the message it fills in
     * @param note  a short line under its title; null when it has none
     */
    public record Suggestion(String key, String title, String text, String note) {
    }

    private final IntentPackItemRepository items;
    private final IntentPackEventRepository events;
    private final PackFiles files;
    private final LabelStore labels;
    private final GatewayAuditService audit;
    private final TransactionOperations transactions;
    private final Clock clock;
    private final boolean backgroundJobs;
    private final PackValidator.Ceilings ceilings;
    private final BiFunction<String, PackFile.Need, PackToolFacts.Declared> declared;
    private final Map<String, Cached> cache = new ConcurrentHashMap<>();
    private final Map<String, WordingFor> worded = new ConcurrentHashMap<>();
    private final Map<String, KindsFor> kinded = new ConcurrentHashMap<>();
    private final Map<String, LimitsFor> limited = new ConcurrentHashMap<>();
    private final Map<String, SuggestionsFor> suggested = new ConcurrentHashMap<>();
    private final Map<String, PlansFor> planned = new ConcurrentHashMap<>();
    private final Map<String, List<PackValidator.Finding>> checkedAlone = Collections.synchronizedMap(
            new LinkedHashMap<>(16, 0.75f, true) {
                @Override
                protected boolean removeEldestEntry(Map.Entry<String, List<PackValidator.Finding>> eldest) {
                    return size() > KEPT_CHECKS;
                }
            });
    private volatile Instant lastCheckWarn = Instant.EPOCH;
    private volatile Instant lastReadWarn = Instant.EPOCH;

    @Autowired
    public PackStore(IntentPackItemRepository items, IntentPackEventRepository events, PackFiles files,
                     LabelStore labels, GatewayAuditService audit, PlatformTransactionManager transactionManager,
                     IntentProperties properties, PackToolFacts toolFacts) {
        this(items, events, files, labels, audit, changeTransactions(transactionManager), Clock.systemUTC(),
                properties.isBackgroundJobs(), PackValidator.Ceilings.of(properties), toolFacts::of);
    }

    /** For tests: the gateway's default limits, and every tool a pack relies on known to move no money. */
    PackStore(IntentPackItemRepository items, IntentPackEventRepository events, PackFiles files, LabelStore labels,
              GatewayAuditService audit, TransactionOperations transactions, Clock clock, boolean backgroundJobs) {
        this(items, events, files, labels, audit, transactions, clock, backgroundJobs,
                PackValidator.Ceilings.of(new IntentProperties()), (tenant, need) -> PackToolFacts.Declared.NO_MONEY);
    }

    PackStore(IntentPackItemRepository items, IntentPackEventRepository events, PackFiles files, LabelStore labels,
              GatewayAuditService audit, TransactionOperations transactions, Clock clock, boolean backgroundJobs,
              PackValidator.Ceilings ceilings, BiFunction<String, PackFile.Need, PackToolFacts.Declared> declared) {
        this.items = items;
        this.events = events;
        this.files = files;
        this.labels = labels;
        this.audit = audit;
        this.transactions = transactions;
        this.clock = clock;
        this.backgroundJobs = backgroundJobs;
        this.ceilings = ceilings;
        this.declared = declared;
    }

    private static TransactionOperations changeTransactions(PlatformTransactionManager transactionManager) {
        TransactionTemplate template = new TransactionTemplate(transactionManager);
        template.setTimeout(CHANGE_TIMEOUT_SECONDS);
        return template;
    }

    /** The pack table's key must exist: checked once before the gateway takes requests. */
    @Override
    public void afterSingletonsInstantiated() {
        long keys;
        try {
            keys = items.countPackKeys();
        } catch (RuntimeException e) {
            throw new IllegalStateException("The config pack store couldn't be read at startup", e);
        }
        if (keys != 1) {
            throw new IllegalStateException("The config pack table is missing its key uk_intent_pack_item_door_key");
        }
        for (PackFile p : files.all()) {
            List<String> refusals = refusals(shippedChecks(p));
            if (!refusals.isEmpty()) {
                log.warn("Config pack \"{}\" version {} is shipped but can't be installed until its file is fixed: {}",
                        p.name(), p.packVersion(), String.join(" ", refusals));
            }
        }
    }

    // ── Reading ─────────────────────────────────────────────────────────────────────────────────────────────

    /** The shipped packs an admin can install. */
    public List<PackFile> shipped() {
        return files.all();
    }

    /**
     * What the gateway's checks find in a shipped pack before it is installed: the pack alone, with its actions'
     * money as the pack says it (its tools are checked once it is on a door). Never throws.
     */
    public List<PackValidator.Finding> shippedChecks(PackFile p) {
        return checks(null, p.items(), null);
    }

    /** The refusals' texts among findings. */
    static List<String> refusals(List<PackValidator.Finding> findings) {
        return findings.stream().filter(PackValidator.Finding::refuses).map(PackValidator.Finding::text).toList();
    }

    /**
     * The request forms a door's pack has in force, for the request reader. Never throws: when the items can't be
     * read and none were read before, the door has none (the reader then reads nothing there).
     */
    public DoorForms forms(String tenant, String door) {
        if (tenant == null || tenant.isBlank() || door == null || door.isBlank()) {
            return DoorForms.NONE;
        }
        try {
            DoorPack p = view(tenant, door, rows(tenant));
            Set<String> parts = new LinkedHashSet<>();
            Map<String, Set<String>> actionsByPart = new LinkedHashMap<>();
            for (ItemView i : p.items()) {
                if (i.section() == PackSection.FORM && i.state() == State.IN_FORCE) {
                    JsonNode body = MAPPER.readTree(i.row().getBody());
                    String part = body.path("part").asText(null);
                    if (part != null && PackFile.PARTS.contains(part)) {
                        parts.add(part);
                        String action = body.path("action").asText(null);
                        actionsByPart.computeIfAbsent(part, x -> new LinkedHashSet<>())
                                .add(action == null || action.isBlank() ? "" : action);
                    }
                }
            }
            return new DoorForms(parts, p.pack(), soleActions(actionsByPart), readingDigest(p), actionCues(p),
                    formItems(p));
        } catch (Exception e) {
            warnRead(tenant, e);
            return DoorForms.NONE;
        }
    }

    /**
     * The items of a shipped config pack the request reader's form would be built from once every item is in force
     * (build order step 77), in the same order as a door's: the gateway checks the form of each shipped pack at startup.
     */
    public static List<FormItem> formItemsOf(PackFile file) {
        List<FormItem> out = new ArrayList<>();
        for (PackFile.Item i : file.items()) {
            if (FORM_SECTIONS.contains(i.section())) {
                out.add(new FormItem(i.section(), i.key(), i.title(), i.body()));
            }
        }
        out.sort(java.util.Comparator.comparing((FormItem f) -> f.section().ordinal()).thenComparing(FormItem::key));
        return out;
    }

    /**
     * The items a door's pack has in force that the request reader's form is built from (build order step 77), in key
     * order within each section, so the same items always give the same form. An item whose body can't be read is left
     * out, as everywhere the reader reads a pack.
     */
    static List<FormItem> formItems(DoorPack p) {
        List<FormItem> out = new ArrayList<>();
        if (p == null) {
            return out;
        }
        for (ItemView i : p.items()) {
            if (!FORM_SECTIONS.contains(i.section()) || i.state() != State.IN_FORCE) {
                continue;
            }
            try {
                JsonNode body = MAPPER.readTree(i.row().getBody());
                if (body != null && body.isObject()) {
                    out.add(new FormItem(i.section(), i.row().getItemKey(), i.row().getTitle(), body));
                }
            } catch (Exception e) {
                // Left out: an item the reader can't read adds nothing to its form.
            }
        }
        out.sort(java.util.Comparator.comparing((FormItem f) -> f.section().ordinal()).thenComparing(FormItem::key));
        return out;
    }

    /**
     * The words for each action a door's pack has in force (build order step 67), for the request reader's negation
     * part: each direction's words with its direction, and the action's own words. An item whose body can't be read,
     * or whose effect isn't one of read, change and send, gives none.
     */
    static List<ActionCue> actionCues(DoorPack p) {
        List<ActionCue> out = new ArrayList<>();
        if (p == null) {
            return out;
        }
        for (ItemView i : p.items()) {
            if (i.section() != PackSection.ACTION || i.state() != State.IN_FORCE) {
                continue;
            }
            try {
                JsonNode body = MAPPER.readTree(i.row().getBody());
                Clause.Effect effect = Clause.Effect.valueOf(body.path(PackCatalog.EFFECT).asText(""));
                String action = i.row().getItemKey();
                JsonNode directions = body.path("directions");
                if (directions.isObject()) {
                    directions.fields().forEachRemaining(d -> {
                        if (d.getValue().isArray()) {
                            d.getValue().forEach(w -> cue(out, w, effect, d.getKey(), action));
                        }
                    });
                }
                JsonNode words = body.path("words");
                if (words.isArray()) {
                    words.forEach(w -> cue(out, w, effect, null, action));
                }
            } catch (Exception e) {
                // Left out: an action the reader can't read gives no words.
            }
        }
        return out;
    }

    private static void cue(List<ActionCue> out, JsonNode word, Clause.Effect effect, String direction,
                            String action) {
        String w = word.isTextual() ? word.asText().strip().toLowerCase(java.util.Locale.ROOT) : "";
        if (!w.isEmpty()) {
            out.add(new ActionCue(w, effect, direction, action));
        }
    }

    /**
     * The fingerprint of what a door reads requests with (build order step 65): its pack's name and version, and the
     * section, key and body of each request form, kind of value and action it has in force (actions since build order
     * step 67, whose words the reader reads for what the person asked not to be done), in a fixed order, so the same
     * items always give the same fingerprint and a change to any of them gives another. Null for a door with no pack.
     */
    static String readingDigest(DoorPack p) {
        if (p == null || p.pack() == null) {
            return null;
        }
        List<String> items = new ArrayList<>();
        for (ItemView i : p.items()) {
            if ((i.section() == PackSection.FORM || i.section() == PackSection.KIND
                    || i.section() == PackSection.ACTION) && i.state() == State.IN_FORCE) {
                String body = i.row().getBody();
                items.add(i.section().name() + "\u0000" + i.row().getItemKey() + "\u0000"
                        + CanonicalJson.s256(body == null ? "" : body));
            }
        }
        Collections.sort(items);
        Map<String, Object> reading = new LinkedHashMap<>();
        reading.put("pack", p.pack());
        reading.put("packVersion", p.packVersion());
        reading.put("items", items);
        return CanonicalJson.s256(CanonicalJson.bytes(reading));
    }

    /**
     * The action of each part's one form in force (build order step 64), by part. A part read by several forms in force
     * has none: today's reader can't tell which of them a request meant, so none is guessed.
     */
    static Map<String, String> soleActions(Map<String, Set<String>> actionsByPart) {
        Map<String, String> actions = new LinkedHashMap<>();
        actionsByPart.forEach((part, names) -> {
            if (names.size() == 1 && !names.iterator().next().isEmpty()) {
                actions.put(part, names.iterator().next());
            }
        });
        return actions;
    }

    /**
     * The words a door's pack has in force (build order step 52): its WORDING items an admin approved, over the
     * gateway's neutral defaults. Worked out once for each copy of the tenant's items, so a step pays a map look-up.
     * Never throws: when the items can't be read and none were read before, the door reads the neutral defaults.
     */
    public Wording wording(String tenant, String door) {
        if (tenant == null || tenant.isBlank() || door == null || door.isBlank()) {
            return Wording.NEUTRAL;
        }
        try {
            List<IntentPackItemEntity> rows = rows(tenant);
            String at = tenant + '\u0000' + door;
            WordingFor held = worded.get(at);
            if (held != null && held.rows() == rows) {
                return held.wording();
            }
            Wording w = wordingOf(view(tenant, door, rows));
            if (worded.size() >= KEPT_WORDING) {
                worded.clear();
            }
            worded.put(at, new WordingFor(rows, w));
            return w;
        } catch (Exception e) {
            warnRead(tenant, e);
            return Wording.NEUTRAL;
        }
    }

    /**
     * The kinds of value a door's pack has in force (build order step 61): its KIND items an admin approved, and the
     * kind each part of a request is read as by its request forms in force. The door's time zone is the caller's to
     * add. Worked out once for each copy of the tenant's items, so a step pays a map look-up. Never throws: when the
     * items can't be read and none were read before, the door has no kinds.
     */
    public DoorKinds kinds(String tenant, String door) {
        if (tenant == null || tenant.isBlank() || door == null || door.isBlank()) {
            return DoorKinds.NONE;
        }
        try {
            List<IntentPackItemEntity> rows = rows(tenant);
            String at = tenant + '\u0000' + door;
            KindsFor held = kinded.get(at);
            if (held != null && held.rows() == rows) {
                return held.kinds();
            }
            DoorKinds k = kindsOf(view(tenant, door, rows));
            if (kinded.size() >= KEPT_WORDING) {
                kinded.clear();
            }
            kinded.put(at, new KindsFor(rows, k));
            return k;
        } catch (Exception e) {
            warnRead(tenant, e);
            return DoorKinds.NONE;
        }
    }

    /**
     * A door's kinds in force, and the kind each part of a request is read as by its forms in force (a form is in
     * force only while every kind it names is). A kind whose body can't be read is left out, and so are the parts
     * that name it.
     */
    static DoorKinds kindsOf(DoorPack p) {
        Map<String, ValueKind> byKey = new LinkedHashMap<>();
        for (ItemView i : p.items()) {
            if (i.section() != PackSection.KIND || i.state() != State.IN_FORCE) {
                continue;
            }
            try {
                byKey.put(i.row().getItemKey(), PackKinds.kind(i.row().getItemKey(), i.row().getTitle(),
                        MAPPER.readTree(i.row().getBody())));
            } catch (Exception e) {
                // Left out: the parts that name it have no kind.
            }
        }
        List<JsonNode> forms = new ArrayList<>();
        for (ItemView i : p.items()) {
            if (i.section() != PackSection.FORM || i.state() != State.IN_FORCE) {
                continue;
            }
            try {
                forms.add(MAPPER.readTree(i.row().getBody()));
            } catch (Exception e) {
                // A form that can't be read names no kinds.
            }
        }
        // Build order step 78: the aliases in force, each for a kind in force whose names may be read as values and
        // giving a value written as that kind writes it; any other is left out, so it gives nothing.
        List<JsonNode> aliases = new ArrayList<>();
        for (ItemView i : p.items()) {
            if (i.section() != PackSection.ALIAS || i.state() != State.IN_FORCE) {
                continue;
            }
            try {
                aliases.add(MAPPER.readTree(i.row().getBody()));
            } catch (Exception e) {
                // Left out: it gives nothing.
            }
        }
        return PackKinds.doorKinds(byKey, forms, p.pack()).withAliases(PackKinds.aliases(byKey, aliases))
                .withDirections(directionsInForce(p)).withMoneyTools(moneyToolsInForce(p))
                .withChangeTools(changeToolsInForce(p));
    }

    /**
     * Build order step 101: the tools a door's actions in force that move money rely on, by the name agents see. An
     * action whose body or tools can't be read names none.
     */
    static Set<String> moneyToolsInForce(DoorPack p) {
        Set<String> out = new TreeSet<>();
        for (ItemView i : p.items()) {
            if (i.section() != PackSection.ACTION || i.state() != State.IN_FORCE) {
                continue;
            }
            try {
                if (MAPPER.readTree(i.row().getBody()).path(PackCatalog.MONEY).asBoolean(false)) {
                    for (PackFile.Need n : needsOf(i.row())) {
                        if (n != null && n.protocol() != null && n.owner() != null && n.key() != null) {
                            out.add(publicName(n.protocol(), n.owner(), n.key()));
                        }
                    }
                }
            } catch (Exception e) {
                // Left out: an action that can't be read names no tool.
            }
        }
        return out;
    }

    /**
     * The change each tool makes at a door: the key of the one change in force that relies on it, by the name agents
     * see. A tool several changes rely on has none, so a card never names the wrong one; a change whose body or tools
     * can't be read names no tool.
     */
    static Map<String, String> changeToolsInForce(DoorPack p) {
        Map<String, Set<String>> changes = new TreeMap<>();
        for (ItemView i : p.items()) {
            if (i.section() != PackSection.ACTION || i.state() != State.IN_FORCE) {
                continue;
            }
            try {
                if ("CHANGE".equals(MAPPER.readTree(i.row().getBody()).path(PackCatalog.EFFECT).asText())) {
                    for (PackFile.Need n : needsOf(i.row())) {
                        if (n != null && n.protocol() != null && n.owner() != null && n.key() != null) {
                            changes.computeIfAbsent(publicName(n.protocol(), n.owner(), n.key()), t -> new TreeSet<>())
                                    .add(i.row().getItemKey());
                        }
                    }
                }
            } catch (Exception e) {
                // Left out: an action that can't be read names no tool.
            }
        }
        return soleActions(changes);
    }

    /** The ways a change may go at a door (build order step 79), from its pack's actions in force. */
    static Set<String> directionsInForce(DoorPack p) {
        List<JsonNode> actions = new ArrayList<>();
        for (ItemView i : p.items()) {
            if (i.section() != PackSection.ACTION || i.state() != State.IN_FORCE) {
                continue;
            }
            try {
                actions.add(MAPPER.readTree(i.row().getBody()));
            } catch (Exception e) {
                // Left out: an action that can't be read names no direction.
            }
        }
        return PackKinds.directions(actions);
    }

    /**
     * The request limits a door's pack has in force (build order step 62): the value of each limit item an admin
     * approved, by key; a limit the pack doesn't set, or whose value can't be read or is below one, isn't listed (the
     * gateway's own applies). The gateway's ceilings are the caller's to apply. Worked out once for each copy of the
     * tenant's items. Never throws: when the items can't be read and none were read before, the door sets no limits.
     */
    public Map<String, Integer> limits(String tenant, String door) {
        if (tenant == null || tenant.isBlank() || door == null || door.isBlank()) {
            return Map.of();
        }
        try {
            List<IntentPackItemEntity> rows = rows(tenant);
            String at = tenant + '\u0000' + door;
            LimitsFor held = limited.get(at);
            if (held != null && held.rows() == rows) {
                return held.limits();
            }
            Map<String, Integer> l = limitsOf(view(tenant, door, rows));
            if (limited.size() >= KEPT_WORDING) {
                limited.clear();
            }
            limited.put(at, new LimitsFor(rows, l));
            return l;
        } catch (Exception e) {
            warnRead(tenant, e);
            return Map.of();
        }
    }

    /** The values of a door's limit items in force, by key; one that can't be read, or is below one, is left out. */
    static Map<String, Integer> limitsOf(DoorPack p) {
        Map<String, Integer> out = new LinkedHashMap<>();
        for (ItemView i : p.items()) {
            if (i.section() != PackSection.LIMIT || i.state() != State.IN_FORCE
                    || DoorLimits.unitOf(i.row().getItemKey()) == null) {
                continue;
            }
            try {
                JsonNode v = MAPPER.readTree(i.row().getBody()).path("value");
                if (v.canConvertToInt() && v.isIntegralNumber() && v.asInt() >= 1) {
                    out.put(i.row().getItemKey(), v.asInt());
                }
            } catch (Exception e) {
                // Left out: the gateway's own applies.
            }
        }
        return Collections.unmodifiableMap(out);
    }

    /**
     * The suggestions a door's pack has in force (build order step 75), in the pack's order: its suggestion items an admin
     * approved. Worked out once for each copy of the tenant's items, so a step pays a map look-up. Never throws: when the
     * items can't be read and none were read before, the door has none.
     */
    public List<Suggestion> suggestions(String tenant, String door) {
        if (tenant == null || tenant.isBlank() || door == null || door.isBlank()) {
            return List.of();
        }
        try {
            List<IntentPackItemEntity> rows = rows(tenant);
            String at = tenant + '\u0000' + door;
            SuggestionsFor held = suggested.get(at);
            if (held != null && held.rows() == rows) {
                return held.suggestions();
            }
            List<Suggestion> l = suggestionsOf(view(tenant, door, rows));
            if (suggested.size() >= KEPT_WORDING) {
                suggested.clear();
            }
            suggested.put(at, new SuggestionsFor(rows, l));
            return l;
        } catch (Exception e) {
            warnRead(tenant, e);
            return List.of();
        }
    }

    /**
     * The suggestion a door's pack has in force whose text is exactly these words (build order step 75), if any: the
     * person sent it as it is, so it counts as typed.
     */
    public Optional<Suggestion> suggestionFor(String tenant, String door, String words) {
        if (words == null || words.isEmpty()) {
            return Optional.empty();
        }
        return suggestions(tenant, door).stream().filter(x -> words.equals(x.text())).findFirst();
    }

    /**
     * A door's suggestion items in force, by their place in the list (lowest first; those without one after, by key);
     * one whose body can't be read as one is left out.
     */
    static List<Suggestion> suggestionsOf(DoorPack p) {
        List<Suggestion> out = new ArrayList<>();
        Map<Suggestion, Integer> place = new HashMap<>();
        for (ItemView i : p.items()) {
            if (i.section() != PackSection.SUGGESTION || i.state() != State.IN_FORCE) {
                continue;
            }
            try {
                JsonNode b = MAPPER.readTree(i.row().getBody());
                String text = b.path("text").isTextual() ? b.path("text").textValue() : null;
                if (text == null || text.isBlank() || text.length() > PackFile.MAX_SUGGESTION_TEXT) {
                    continue;
                }
                String note = b.path("note").isTextual() ? b.path("note").textValue() : null;
                Suggestion one = new Suggestion(i.row().getItemKey(), i.row().getTitle(), text, note);
                out.add(one);
                place.put(one, b.path("place").isInt() ? b.path("place").intValue() : Integer.MAX_VALUE);
            } catch (Exception e) {
                // Left out.
            }
        }
        out.sort(Comparator.comparing((Suggestion x) -> place.get(x)).thenComparing(Suggestion::key));
        return List.copyOf(out);
    }

    /**
     * The plans a door's pack has in force, and each of its request forms in force as a step of its own (build order
     * step 114): what the gateway can ask the person to fill in before a request runs. Worked out once for each copy of
     * the tenant's items. Never throws: when the items can't be read and none were read before, the door has none.
     */
    public DoorPlans plans(String tenant, String door) {
        if (tenant == null || tenant.isBlank() || door == null || door.isBlank()) {
            return DoorPlans.NONE;
        }
        try {
            List<IntentPackItemEntity> rows = rows(tenant);
            String at = tenant + '\u0000' + door;
            PlansFor held = planned.get(at);
            if (held != null && held.rows() == rows) {
                return held.plans();
            }
            DoorPlans l = plansOf(view(tenant, door, rows));
            if (planned.size() >= KEPT_WORDING) {
                planned.clear();
            }
            planned.put(at, new PlansFor(rows, l));
            return l;
        } catch (Exception e) {
            warnRead(tenant, e);
            return DoorPlans.NONE;
        }
    }

    /**
     * A door's plans in force, by key, and each request form in force as a step of its own (its action's title as the
     * step's text). A part whose kind isn't in force, or whose action lists no ways, is left out of its step: nobody
     * could fill it in. A plan one of whose forms can't be read is left out.
     */
    static DoorPlans plansOf(DoorPack p) {
        Map<String, JsonNode> actions = new HashMap<>();
        Map<String, String> actionTitles = new HashMap<>();
        Map<String, JsonNode> forms = new LinkedHashMap<>();
        Map<String, String> formTitles = new HashMap<>();
        List<ItemView> plans = new ArrayList<>();
        for (ItemView i : p.items()) {
            if (i.state() != State.IN_FORCE) {
                continue;
            }
            try {
                switch (i.section()) {
                    case ACTION -> {
                        actions.put(i.row().getItemKey(), MAPPER.readTree(i.row().getBody()));
                        actionTitles.put(i.row().getItemKey(), i.row().getTitle());
                    }
                    case FORM -> {
                        forms.put(i.row().getItemKey(), MAPPER.readTree(i.row().getBody()));
                        formTitles.put(i.row().getItemKey(), i.row().getTitle());
                    }
                    case PLAN -> plans.add(i);
                    default -> {
                    }
                }
            } catch (Exception e) {
                // Left out: an item that can't be read asks for nothing.
            }
        }
        Map<String, ValueKind> kinds = kindsOf(p).byKey();
        Map<String, DoorPlans.Step> byForm = new LinkedHashMap<>();
        Map<String, DoorPlans.Step> byPart = new LinkedHashMap<>();
        forms.forEach((key, body) -> {
            String part = PackValidator.text(body, "part");
            String action = PackValidator.text(body, "action");
            if (part == null || !PackFile.PARTS.contains(part) || action == null) {
                return;
            }
            DoorPlans.Step s = new DoorPlans.Step(part, action, actionTitles.getOrDefault(action,
                    formTitles.get(key)), false, planFields(body, actions.get(action), kinds));
            byForm.put(key, s);
            byPart.putIfAbsent(part, s);
        });
        List<DoorPlans.Plan> out = new ArrayList<>();
        for (ItemView i : plans) {
            try {
                JsonNode b = MAPPER.readTree(i.row().getBody());
                List<String> phrases = new ArrayList<>();
                b.path("words").forEach(w -> phrases.add(DoorPlans.plain(w.asText(""))));
                List<DoorPlans.Step> steps = new ArrayList<>();
                boolean whole = true;
                for (JsonNode s : b.path("steps")) {
                    DoorPlans.Step form = byForm.get(s.path("form").asText(""));
                    if (form == null) {
                        whole = false;
                        break;
                    }
                    steps.add(new DoorPlans.Step(form.part(), form.action(), s.path("text").asText(form.text()),
                            s.path("optional").asBoolean(false), form.fields()));
                }
                if (whole && !steps.isEmpty()) {
                    out.add(new DoorPlans.Plan(i.row().getItemKey(), i.row().getTitle(), phrases, steps));
                }
            } catch (Exception e) {
                // Left out.
            }
        }
        out.sort(Comparator.comparing(DoorPlans.Plan::key));
        return new DoorPlans(out, byPart);
    }

    /** The parts of a request one of a door's forms reads, as a plan's card asks for them. */
    private static List<DoorPlans.Field> planFields(JsonNode form, JsonNode action, Map<String, ValueKind> kinds) {
        List<DoorPlans.Field> out = new ArrayList<>();
        for (JsonNode s : form.path("slots")) {
            String role = PackValidator.text(s, "role");
            PackCatalog.Role r = PackCatalog.ROLES.get(role);
            if (r == null) {
                continue;
            }
            String kindKey = PackValidator.text(s, "kind");
            ValueKind kind = kindKey == null ? null : kinds.get(kindKey);
            List<String> ways = new ArrayList<>();
            if (r.kinded() == PackCatalog.Kinded.NONE) {
                PackCatalog.ACTION_VALUES.forEach((field, of) -> {
                    if (of.equals(role) && action != null) {
                        action.path(field).fieldNames().forEachRemaining(ways::add);
                    }
                });
            }
            if (r.kinded() == PackCatalog.Kinded.REQUIRED ? kind == null : ways.isEmpty()) {
                continue;
            }
            String label = PackValidator.text(s, "label");
            out.add(new DoorPlans.Field(role, kindKey, PackValidator.text(s, "rule"),
                    s.path("most").isInt() ? s.path("most").intValue()
                            : DoorKinds.TARGET.equals(role) ? DoorPlans.MOST_NAMED : 1,
                    label != null ? label : capital(DoorKinds.TARGET.equals(role) ? kind.one() : r.plain()),
                    PackValidator.text(s, "type"), ways));
        }
        return out;
    }

    /**
     * One of a door's kinds of value to try values with (build order step 61), in any state but removed: an admin tries
     * a kind before approving it. Empty when the door has no such kind, or its body can't be read as one.
     */
    public Optional<ValueKind> kindToTry(String tenant, String door, String key) {
        if (tenant == null || door == null || key == null) {
            return Optional.empty();
        }
        for (IntentPackItemEntity r : items.findByDoor(tenant, door)) {
            if (IntentPackItemEntity.RETIRED.equals(r.getStatus()) || !PackSection.KIND.name().equals(r.getSection())
                    || !key.equals(r.getItemKey())) {
                continue;
            }
            try {
                return Optional.of(PackKinds.kind(r.getItemKey(), r.getTitle(), MAPPER.readTree(r.getBody())));
            } catch (Exception e) {
                return Optional.empty();
            }
        }
        return Optional.empty();
    }

    /**
     * The parts of a request each kind of value is read as, by kind key: "what it's about" and the like, with the
     * request form that reads it (drafts too, so an admin sees what a kind is for before approving it).
     */
    static Map<String, List<String>> partsReadAs(DoorPack p) {
        Map<String, List<String>> out = new LinkedHashMap<>();
        for (ItemView i : p.items()) {
            if (i.section() != PackSection.FORM) {
                continue;
            }
            try {
                for (JsonNode slot : MAPPER.readTree(i.row().getBody()).path("slots")) {
                    String kind = slot.path("kind").asText(null);
                    PackCatalog.Role role = PackCatalog.ROLES.get(slot.path("role").asText(""));
                    if (kind != null && role != null) {
                        out.computeIfAbsent(kind, k -> new ArrayList<>())
                                .add(capital(role.plain()) + ", in \"" + i.row().getTitle() + "\"");
                    }
                }
            } catch (Exception e) {
                // A form that can't be read names no kinds.
            }
        }
        return out;
    }

    private static String capital(String s) {
        return s == null || s.isEmpty() ? s : Character.toUpperCase(s.charAt(0)) + s.substring(1);
    }

    /** A door's WORDING items in force, as words. An item whose text can't be read is left out (its default shows). */
    static Wording wordingOf(DoorPack p) {
        Map<WordingKey, Wording.Text> texts = new java.util.EnumMap<>(WordingKey.class);
        for (ItemView i : p.items()) {
            if (i.section() != PackSection.WORDING || i.state() != State.IN_FORCE) {
                continue;
            }
            Optional<WordingKey> key = WordingKey.of(i.row().getItemKey());
            if (key.isEmpty()) {
                continue;
            }
            try {
                JsonNode body = MAPPER.readTree(i.row().getBody());
                String text = body.path("text").asText(null);
                String one = body.path("textOne").asText(null);
                if (text != null && !text.isBlank()) {
                    texts.put(key.get(), new Wording.Text(text, key.get().one() ? one : null));
                }
            } catch (Exception e) {
                // Left out: its neutral default shows.
            }
        }
        return Wording.of(texts, p.pack());
    }

    /** A door's pack as an admin sees it: drafts and approved items, with where each stands now. */
    public DoorPack door(String tenant, String door) {
        return view(tenant, door, readRows(tenant));
    }

    /** One item's history, newest first. */
    public List<IntentPackEventEntity> history(String tenant, UUID item, int limit) {
        return events.history(tenant, item, PageRequest.of(0, Math.max(1, Math.min(limit, 100))));
    }

    /** One item of a tenant, in any state. */
    public Optional<IntentPackItemEntity> item(String tenant, UUID id) {
        return id == null ? Optional.empty() : items.findById(id).filter(r -> r.getWsTenantName().equals(tenant));
    }

    private List<IntentPackItemEntity> rows(String tenant) {
        Cached held = cache.get(tenant);
        long now = System.nanoTime();
        if (held != null && now - held.loadedAt() < REFRESH_NANOS) {
            return held.rows();
        }
        try {
            return readRows(tenant);
        } catch (RuntimeException e) {
            if (held != null) {
                warnRead(tenant, e);
                return held.rows();
            }
            throw e;
        }
    }

    private List<IntentPackItemEntity> readRows(String tenant) {
        List<IntentPackItemEntity> read = List.copyOf(items.findByTenant(tenant));
        cache.put(tenant, new Cached(read, System.nanoTime()));
        return read;
    }

    /** Forgets the tenant's copy, so the next read sees every change committed so far. */
    public void forget(String tenant) {
        if (tenant != null) {
            cache.remove(tenant);
        }
    }

    private void warnRead(String tenant, Exception e) {
        Instant now = clock.instant();
        if (now.isAfter(lastReadWarn.plusSeconds(60))) {
            lastReadWarn = now;
            log.warn("Config packs of tenant '{}' couldn't be read ({}); the request forms read before are used, or "
                    + "none", tenant, e.getClass().getSimpleName());
        }
    }

    DoorPack view(String tenant, String door, List<IntentPackItemEntity> all) {
        LabelStore.TenantLabels deciding = labels.deciding(tenant);
        List<IntentPackItemEntity> mine = new ArrayList<>();
        String pack = null;
        Integer version = null;
        for (IntentPackItemEntity r : all) {
            if (!door.equals(r.getDoorClientId()) || IntentPackItemEntity.RETIRED.equals(r.getStatus())) {
                continue;
            }
            pack = r.getPackName();
            version = r.getPackVersion();
            mine.add(r);
        }
        List<ItemView> out = new ArrayList<>(views(tenant, mine, deciding));
        out.sort(Comparator.comparing((ItemView i) -> i.section().ordinal())
                .thenComparing(i -> i.row().getItemKey()));
        return new DoorPack(door, pack, version, List.copyOf(out));
    }

    ItemView itemView(IntentPackItemEntity r, LabelStore.TenantLabels deciding) {
        PackSection section = PackSection.of(r.getSection());
        List<PackFile.Need> needs = needsOf(r);
        List<NeedView> needViews = new ArrayList<>();
        String blocked = null;
        for (PackFile.Need n : needs) {
            NeedView v = needView(n, deciding);
            needViews.add(v);
            if (!v.decides() && blocked == null) {
                blocked = v.name() + " (" + v.state() + ")";
            }
        }
        boolean labelsDecide = blocked == null;
        if (!IntentPackItemEntity.APPROVED.equals(r.getStatus())) {
            return new ItemView(r, section, State.DRAFT, null, null, labelsDecide, null, List.copyOf(needViews),
                    List.of());
        }
        Check c = check(boundOf(r), deciding);
        if (c.cause() == null) {
            return new ItemView(r, section, State.IN_FORCE, null, null, false, c.flagged(), List.copyOf(needViews),
                    List.of());
        }
        return new ItemView(r, section, State.SUSPENDED, c.cause(), c.text(), labelsDecide, null,
                List.copyOf(needViews), List.of());
    }

    /** An item another item decides only with: its approval item, or a kind of value it reads (build order step 61). */
    record Dependency(PackSection section, String key, String title) {

        static Dependency of(PackFile.Item i) {
            return new Dependency(i.section(), i.key(), i.title());
        }

        String ref() {
            return section.name() + "/" + key;
        }
    }

    /**
     * Where an item stands with the gateway's checks too: a refusal stops an approved item and keeps a draft from
     * being approved, and an item that waits for others (a money action's approval item, a form's kinds of value)
     * decides only while every one of them is in force.
     *
     * @param about     the findings about it
     * @param waitsOn   the items it decides only with, in order
     * @param viewsOf   where each of the door's items stands so far, by "SECTION/key"
     */
    ItemView itemView(IntentPackItemEntity r, LabelStore.TenantLabels deciding, List<PackValidator.Finding> about,
                      List<Dependency> waitsOn, Map<String, ItemView> viewsOf) {
        ItemView base = itemView(r, deciding);
        PackValidator.Finding refusal = about.stream().filter(PackValidator.Finding::refuses).findFirst()
                .orElse(null);
        Dependency missing = null;
        List<String> refs = new ArrayList<>();
        for (Dependency d : waitsOn) {
            refs.add(d.ref());
            ItemView v = viewsOf.get(d.ref());
            if (missing == null && (v == null || v.state() != State.IN_FORCE)) {
                missing = d;
            }
        }
        boolean waits = missing != null;
        String waitsFor = waits ? missing.title() : null;
        String waitsKey = waits ? missing.key() : null;
        PackSection waitsSection = waits ? missing.section() : null;
        boolean blocked = refusal != null || waits;
        if (base.state() == State.DRAFT || base.state() == State.SUSPENDED) {
            return new ItemView(r, base.section(), base.state(), base.cause(), base.causeText(),
                    base.canApprove() && !blocked, null, base.needs(), about, waitsFor, waitsKey, waitsSection, refs);
        }
        if (refusal != null) {
            return new ItemView(r, base.section(), State.SUSPENDED, FAILS_CHECKS,
                    String.format(FAILS_TEXT, refusal.text()), false, null, base.needs(), about, waitsFor, waitsKey,
                    waitsSection, refs);
        }
        if (waits) {
            String cause = switch (missing.section()) {
                case APPROVAL -> APPROVAL_NOT_IN_FORCE;
                case FORM -> FORM_NOT_IN_FORCE;
                default -> KIND_NOT_IN_FORCE;
            };
            String text = switch (missing.section()) {
                case APPROVAL -> WAITS_TEXT;
                case FORM -> FORM_WAITS_TEXT;
                default -> KIND_WAITS_TEXT;
            };
            return new ItemView(r, base.section(), State.SUSPENDED, cause, String.format(text, missing.title()), false,
                    null, base.needs(), about, waitsFor, waitsKey, waitsSection, refs);
        }
        return new ItemView(r, base.section(), State.IN_FORCE, null, null, false, base.flagged(), base.needs(), about,
                null, null, null, refs);
    }

    /** Whether an item stopped only because something it decides with isn't in force (it decides again by itself). */
    static boolean waitingCause(String cause) {
        return APPROVAL_NOT_IN_FORCE.equals(cause) || KIND_NOT_IN_FORCE.equals(cause)
                || FORM_NOT_IN_FORCE.equals(cause);
    }

    /**
     * Each of a door's items as an admin sees it, in the order given (the door's items that aren't removed). The
     * approval items and kinds of value come first, since a form or action that moves money with no amount decides
     * only while its approval item is in force, and a form reads its parts only while the kinds it names are. Plans
     * come last (build order step 114): a plan is offered only while the forms its steps use are in force.
     */
    List<ItemView> views(String tenant, List<IntentPackItemEntity> mine, LabelStore.TenantLabels deciding) {
        List<PackFile.Item> asItems = new ArrayList<>(mine.size());
        for (IntentPackItemEntity r : mine) {
            asItems.add(asItem(r));
        }
        List<PackValidator.Finding> findings = checks(tenant, asItems, deciding);
        ItemView[] out = new ItemView[mine.size()];
        Map<String, ItemView> first = new HashMap<>();
        for (int pass = 0; pass < 3; pass++) {
            for (int k = 0; k < mine.size(); k++) {
                PackFile.Item it = asItems.get(k);
                int turn = switch (it.section()) {
                    case FORM, ACTION -> 1;
                    case PLAN -> 2;
                    default -> 0;
                };
                if (turn != pass) {
                    continue;
                }
                boolean dependent = pass > 0;
                List<PackValidator.Finding> about = findings.stream().filter(f -> f.about(it.section(), it.key()))
                        .toList();
                List<Dependency> waitsOn = dependent ? dependencies(asItems, it, findings) : List.of();
                ItemView v = itemView(mine.get(k), deciding, about, waitsOn, first);
                first.put(it.section().name() + "/" + it.key(), v);
                out[k] = v;
            }
        }
        return List.of(out);
    }

    /**
     * The items a form, an action or a plan decides only with: a form's or action's approval item, then the kinds of
     * value a form reads; the request forms a plan's steps use.
     */
    static List<Dependency> dependencies(List<PackFile.Item> items, PackFile.Item it,
                                         List<PackValidator.Finding> findings) {
        List<Dependency> out = new ArrayList<>();
        PackFile.Item asks = PackValidator.askingApproval(items, it, findings);
        if (asks != null) {
            out.add(Dependency.of(asks));
        }
        PackValidator.kindsNamed(items, it).forEach(k -> out.add(Dependency.of(k)));
        PackValidator.formsNamed(items, it).forEach(f -> out.add(Dependency.of(f)));
        return out;
    }

    /** One item of a door as an admin sees it, with the door's other items around it. */
    private ItemView viewOf(String tenant, String door, IntentPackItemEntity r, LabelStore.TenantLabels deciding) {
        List<IntentPackItemEntity> mine = new ArrayList<>();
        int at = -1;
        for (IntentPackItemEntity x : items.findByDoor(tenant, door)) {
            if (IntentPackItemEntity.RETIRED.equals(x.getStatus())) {
                continue;
            }
            if (x.getId().equals(r.getId())) {
                at = mine.size();
                mine.add(r);
            } else {
                mine.add(x);
            }
        }
        if (at < 0) {
            at = mine.size();
            mine.add(r);
        }
        return views(tenant, mine, deciding).get(at);
    }

    /** A stored item, read back as the item of the pack file it was installed from. */
    static PackFile.Item asItem(IntentPackItemEntity r) {
        JsonNode body;
        try {
            body = MAPPER.readTree(r.getBody());
        } catch (Exception e) {
            throw new IllegalStateException("A stored config pack item can't be read", e);
        }
        if (!(body instanceof ObjectNode o)) {
            throw new IllegalStateException("A stored config pack item can't be read");
        }
        return new PackFile.Item(PackSection.of(r.getSection()), r.getItemKey(), r.getTitle(), o, r.getBodyS256(),
                needsOf(r));
    }

    /**
     * The gateway's checks of a pack's items (build order step 46): the pack alone, kept per content, and in a tenant
     * also against the labels that decide there and what their tools declare. Never throws: checks that can't run
     * refuse everything, so nothing decides on a pack the gateway couldn't check.
     *
     * @param deciding the tenant's labels, or null to check the pack alone (with its money as the pack says it)
     */
    List<PackValidator.Finding> checks(String tenant, List<PackFile.Item> items, LabelStore.TenantLabels deciding) {
        try {
            List<PackValidator.Finding> out = new ArrayList<>(checkedAlone(items));
            out.addAll(PackValidator.inTenant(items, deciding == null ? null
                    : need -> tool(tenant, need, deciding)));
            return List.copyOf(out);
        } catch (RuntimeException e) {
            Instant now = clock.instant();
            if (now.isAfter(lastCheckWarn.plusSeconds(60))) {
                lastCheckWarn = now;
                log.warn("A config pack couldn't be checked ({}); none of its items decides until it can be",
                        e.getClass().getSimpleName());
            }
            List<String> all = items.stream().map(i -> PackValidator.ref(i.section(), i.key())).toList();
            return List.of(new PackValidator.Finding(PackValidator.NOT_CHECKED, PackValidator.Level.REFUSE, all,
                    PackValidator.HEADLINES.get(PackValidator.NOT_CHECKED),
                    "The gateway couldn't check this pack, so none of its items decides until it can."));
        }
    }

    private List<PackValidator.Finding> checkedAlone(List<PackFile.Item> items) {
        StringBuilder sb = new StringBuilder();
        for (PackFile.Item i : items) {
            sb.append(i.section().name()).append('\u0000').append(i.key()).append('\u0000').append(i.title())
                    .append('\u0000').append(i.bodyJson()).append('\u0000').append(json(i.needs())).append('\n');
        }
        String key = CanonicalJson.s256(sb.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8));
        List<PackValidator.Finding> held = checkedAlone.get(key);
        if (held != null) {
            return held;
        }
        List<PackValidator.Finding> found = List.copyOf(PackValidator.alone(items, ceilings));
        checkedAlone.put(key, found);
        return found;
    }

    /**
     * What the gateway knows in a tenant about a tool a pack relies on: what each label deciding for it says it does,
     * and what it declares at the version the pack names and at each version a label decides for now. The strictest
     * reading counts: a version that moves money makes it move money; a version whose definition can't be read makes
     * it "may move money", unless that is only the pack's own version while labels decide for other versions whose
     * definitions are known (the versions the gateway lets through are then known).
     */
    private PackValidator.Tool tool(String tenant, PackFile.Need n, LabelStore.TenantLabels deciding) {
        CapabilityType type = typeOf(n.protocol());
        String name = publicName(n.protocol(), n.owner(), n.key());
        Set<String> effects = new TreeSet<>();
        PackToolFacts.Declared atPin = declared(tenant, n);
        boolean moves = Boolean.TRUE.equals(atPin.money());
        boolean unknown = false;
        boolean amount = atPin.amount();
        boolean atItsPin = false;
        List<StoredLabel> now = deciding.byKey(type, n.owner(), n.key());
        for (StoredLabel s : now) {
            if (s.label() != null && s.label().effect() != null) {
                effects.add(effectWord(s.label().effect()));
            }
            if (s.publicName() != null) {
                name = s.publicName();
            }
            if (n.pin().equals(s.pin())) {
                atItsPin = true;
                continue;
            }
            PackToolFacts.Declared other = declared(tenant, new PackFile.Need(n.protocol(), n.owner(), n.key(),
                    s.pinFormat(), s.pin()));
            moves |= Boolean.TRUE.equals(other.money());
            unknown |= other.money() == null;
            amount |= other.amount();
        }
        if (atPin.money() == null && (atItsPin || now.isEmpty())) {
            unknown = true;
        }
        Boolean money = moves ? Boolean.TRUE : unknown ? null : Boolean.FALSE;
        return new PackValidator.Tool(name, effects, money, amount, !now.isEmpty() && !atItsPin);
    }

    private PackToolFacts.Declared declared(String tenant, PackFile.Need n) {
        PackToolFacts.Declared d = declared == null ? null : declared.apply(tenant, n);
        return d == null ? PackToolFacts.Declared.UNKNOWN : d;
    }

    /** A label's effect in the words a pack uses. */
    static String effectWord(ToolEffect e) {
        return switch (e) {
            case READ -> "READ";
            case WRITE -> "CHANGE";
            case SEND -> "SEND";
            case HANDOVER -> "HANDOVER";
        };
    }

    /** Why an item waits for its approval item, for a refusal: the gateway's flag about it. */
    /** Why an item waits for another: a money action with no amount asks every time; a form reads its kinds. */
    private static String waitReason(ItemView v, String ref) {
        if (ref != null && ref.startsWith(PackSection.KIND.name() + "/")) {
            return KIND_WAIT_REASON;
        }
        if (ref != null && ref.startsWith(PackSection.FORM.name() + "/")) {
            return FORM_WAIT_REASON;
        }
        return v.checks().stream().filter(f -> PackValidator.NO_AMOUNT.equals(f.code()))
                .map(PackValidator.Finding::text).findFirst().orElse("");
    }

    /** The title of one of a door's items, by "SECTION/key"; the key itself when the door doesn't have it. */
    private static String titleOf(List<IntentPackItemEntity> mine, String ref) {
        for (IntentPackItemEntity r : mine) {
            if (ref.equals(r.getSection() + "/" + r.getItemKey())) {
                return r.getTitle();
            }
        }
        return ref.substring(ref.indexOf('/') + 1);
    }

    private NeedView needView(PackFile.Need n, LabelStore.TenantLabels deciding) {
        CapabilityType type = typeOf(n.protocol());
        String name = publicName(n.protocol(), n.owner(), n.key());
        List<StoredLabel> changed = deciding.changedByKey(type, n.owner(), n.key());
        if (!changed.isEmpty()) {
            return new NeedView(name, "its tool changed since its label was approved", false, false);
        }
        List<StoredLabel> now = deciding.byKey(type, n.owner(), n.key());
        if (now.isEmpty()) {
            return new NeedView(name, "its label isn't approved", false, false);
        }
        boolean wording = now.stream().anyMatch(s -> s.status() == LabelStatus.STALE);
        String shown = now.get(0).publicName();
        return new NeedView(shown != null ? shown : name, wording ? "approved; its tool's wording changed"
                : "approved", true, wording);
    }

    /** Where an approved item stands against its labels now. */
    record Check(String cause, String text, String flagged) {
    }

    static Check check(List<Bound> bound, LabelStore.TenantLabels deciding) {
        String flagged = null;
        for (Bound b : bound) {
            CapabilityType type = typeOf(b.protocol());
            String name = b.name() != null ? b.name() : publicName(b.protocol(), b.owner(), b.key());
            if (!deciding.changedByKey(type, b.owner(), b.key()).isEmpty()) {
                return new Check(LABEL_CHANGED, "The tool " + name + " changed since its label was approved; its "
                        + "label waits for review.", null);
            }
            List<StoredLabel> now = deciding.byKey(type, b.owner(), b.key());
            if (now.isEmpty()) {
                return new Check(LABEL_NOT_APPROVED, "The label of " + name + " isn't approved.", null);
            }
            StoredLabel same = now.stream().filter(s -> b.meaning().equals(meaning(s))).findFirst().orElse(null);
            if (same == null) {
                return new Check(LABEL_DIFFERENT, "The label of " + name + " was approved again and now says "
                        + "something else: approve this item again.", null);
            }
            if (same.status() == LabelStatus.STALE && flagged == null) {
                flagged = "The tool " + name + " changed its wording only; its label still decides.";
            }
        }
        return new Check(null, null, flagged);
    }

    // ── Admins' changes ─────────────────────────────────────────────────────────────────────────────────────

    /** Installs a shipped pack on a door: every item becomes a draft. */
    public Result install(String tenant, String door, String packName, String reason, String adminSub,
                          String adminName, String requestId) {
        if (!validReason(reason)) {
            return new Invalid(BAD_REASON);
        }
        Optional<PackFile> file = packName == null ? Optional.empty() : files.find(packName.strip());
        if (file.isEmpty()) {
            return new Invalid(NO_PACK);
        }
        PackFile p = file.get();
        List<String> refused = refusals(shippedChecks(p));
        if (!refused.isEmpty()) {
            return new Refused(CANT_INSTALL, refused);
        }
        String why = reason.strip();
        return write(tenant, (at) -> {
            List<IntentPackItemEntity> rows = items.findByDoor(tenant, door);
            for (IntentPackItemEntity r : rows) {
                if (IntentPackItemEntity.RETIRED.equals(r.getStatus())) {
                    continue;
                }
                if (!r.getPackName().equals(p.name())) {
                    return new Refused(String.format(OTHER_PACK, r.getPackName()));
                }
                if (r.getPackVersion() != p.packVersion()) {
                    return new Refused(String.format(OTHER_VERSION, r.getPackVersion(), r.getPackName(),
                            p.packVersion()));
                }
            }
            Map<String, IntentPackItemEntity> byKey = new LinkedHashMap<>();
            rows.forEach(r -> byKey.put(r.getSection() + "/" + r.getItemKey(), r));
            List<IntentPackItemEntity> changed = new ArrayList<>();
            for (PackFile.Item i : p.items()) {
                IntentPackItemEntity r = byKey.get(i.section().name() + "/" + i.key());
                if (r != null && !IntentPackItemEntity.RETIRED.equals(r.getStatus())) {
                    continue; // installed already
                }
                if (r == null) {
                    r = IntentPackItemEntity.builder().id(UUID.randomUUID()).wsTenantName(tenant).doorClientId(door)
                            .section(i.section().name()).itemKey(i.key()).version(0L).build();
                }
                r.setPackName(p.name());
                r.setPackVersion(p.packVersion());
                r.setTitle(i.title());
                r.setBody(i.bodyJson());
                r.setBodyS256(i.bodyS256());
                r.setNeeds(json(i.needs()));
                r.setBound(null);
                r.setStatus(IntentPackItemEntity.DRAFT);
                r.setVersion(r.getVersion() + 1);
                r.setSource(p.source());
                stamp(r, at, adminSub, adminName, why);
                r.setApprovedAt(null);
                r.setApprovedBy(null);
                r.setApprovedByName(null);
                clearSuspension(r);
                items.save(r);
                event(r, IntentPackEventEntity.INSTALLED, at, adminSub, adminName, why, null, null);
                changed.add(r);
            }
            if (changed.isEmpty()) {
                return new Unchanged();
            }
            return new Done(changed, Map.of());
        }, done -> audit(tenant, door, "INSTALLED", done, p.name(), p.packVersion(), adminSub, adminName, why,
                requestId));
    }

    /** An admin approves one item: a draft, or a suspended item whose labels decide again. */
    public Result approve(String tenant, String door, UUID id, long expectedVersion, String reason, String adminSub,
                          String adminName, String requestId) {
        if (!validReason(reason)) {
            return new Invalid(BAD_REASON);
        }
        if (id == null) {
            return new NotFound();
        }
        String why = reason.strip();
        return write(tenant, (at) -> {
            IntentPackItemEntity r = items.findById(id).orElse(null);
            if (r == null || !tenant.equals(r.getWsTenantName()) || !door.equals(r.getDoorClientId())) {
                return new NotFound();
            }
            if (r.getVersion() != expectedVersion) {
                return new Conflict(r.getVersion());
            }
            if (IntentPackItemEntity.RETIRED.equals(r.getStatus())) {
                return new Refused(RETIRED_ITEM);
            }
            LabelStore.TenantLabels deciding = labels.deciding(tenant);
            if (r.hasProposal()) {
                List<String> problems = waitingEditProblems(r);
                if (!problems.isEmpty()) {
                    return new Refused(refusedEdit(r), problems);
                }
                String refused = approveEdit(r, deciding, at, adminSub, adminName, why);
                return refused != null ? new Refused(refused) : new Done(List.of(r), Map.of());
            }
            ItemView v = viewOf(tenant, door, r, deciding);
            if (v.state() == State.IN_FORCE) {
                return new Unchanged();
            }
            PackValidator.Finding refusal = v.refusal();
            if (refusal != null) {
                return new Refused(refusal.text());
            }
            String labelsMissing = missingLabels(r, deciding);
            if (labelsMissing != null) {
                return new Refused(labelsMissing);
            }
            if (v.waitsFor() != null) {
                return new Refused(String.format(WAITS_FOR, v.waitsFor(), waitReason(v, v.waitsForSection() == null
                        ? null : v.waitsForSection().name() + "/" + v.waitsForKey())).strip());
            }
            String refused = approveOne(r, deciding, at, adminSub, adminName, why);
            if (refused != null) {
                return new Refused(refused);
            }
            return new Done(List.of(r), Map.of());
        }, done -> audit(tenant, door, "APPROVED", done, null, null, adminSub, adminName, why, requestId));
    }

    /**
     * An admin approves every draft and suspended item of a door that the page showed at these versions and whose
     * labels decide; the others are skipped, with why. Approval items go first, so a form or action that decides
     * only with its approval item in force can be approved with it.
     */
    public Result approveAll(String tenant, String door, Map<UUID, Long> seen, String reason, String adminSub,
                             String adminName, String requestId) {
        if (!validReason(reason)) {
            return new Invalid(BAD_REASON);
        }
        if (seen == null || seen.isEmpty()) {
            return new Refused(NOTHING_TO_APPROVE);
        }
        String why = reason.strip();
        return write(tenant, (at) -> {
            LabelStore.TenantLabels deciding = labels.deciding(tenant);
            List<IntentPackItemEntity> changed = new ArrayList<>();
            Map<String, String> skipped = new LinkedHashMap<>();
            List<IntentPackItemEntity> mine = new ArrayList<>();
            for (IntentPackItemEntity r : items.findByDoor(tenant, door)) {
                if (!IntentPackItemEntity.RETIRED.equals(r.getStatus())) {
                    mine.add(r);
                }
            }
            List<ItemView> views = views(tenant, mine, deciding);
            Map<UUID, ItemView> viewOf = new HashMap<>();
            Set<String> inForce = new HashSet<>();
            for (int k = 0; k < mine.size(); k++) {
                ItemView v = views.get(k);
                viewOf.put(mine.get(k).getId(), v);
                if (v.state() == State.IN_FORCE) {
                    inForce.add(v.section().name() + "/" + v.row().getItemKey());
                }
            }
            // What others wait for goes first: approval items and kinds of value, then the rest, plans last.
            List<IntentPackItemEntity> ordered = new ArrayList<>(mine);
            ordered.sort(Comparator.comparing(r -> FIRST_SECTIONS.contains(r.getSection()) ? 0
                    : PackSection.PLAN.name().equals(r.getSection()) ? 2 : 1));
            for (IntentPackItemEntity r : ordered) {
                if (!seen.containsKey(r.getId())) {
                    continue;
                }
                ItemView v = viewOf.get(r.getId());
                if (v.state() == State.IN_FORCE && !r.hasProposal()) {
                    continue;
                }
                if (!Objects.equals(seen.get(r.getId()), r.getVersion())) {
                    skipped.put(r.getTitle(), "it changed since the page was read");
                    continue;
                }
                if (r.hasProposal()) {
                    List<String> problems = waitingEditProblems(r);
                    String refused = problems.isEmpty() ? approveEdit(r, deciding, at, adminSub, adminName, why)
                            : String.join(" ", problems);
                    if (refused != null) {
                        skipped.put(r.getTitle(), refused);
                    } else {
                        changed.add(r);
                    }
                    continue;
                }
                PackValidator.Finding refusal = v.refusal();
                if (refusal != null) {
                    skipped.put(r.getTitle(), refusal.text());
                    continue;
                }
                String labelsMissing = missingLabels(r, deciding);
                if (labelsMissing != null) {
                    skipped.put(r.getTitle(), labelsMissing);
                    continue;
                }
                String stillWaiting = v.dependsOn().stream().filter(ref -> !inForce.contains(ref)).findFirst()
                        .orElse(null);
                if (stillWaiting != null) {
                    String title = titleOf(mine, stillWaiting);
                    skipped.put(r.getTitle(), String.format(WAITS_FOR, title, waitReason(v, stillWaiting)).strip());
                    continue;
                }
                if (waitingCause(v.cause())) {
                    // Approved already: it decides again by itself now that what it waits for is in force.
                    inForce.add(r.getSection() + "/" + r.getItemKey());
                    continue;
                }
                String refused = approveOne(r, deciding, at, adminSub, adminName, why);
                if (refused != null) {
                    skipped.put(r.getTitle(), refused);
                    continue;
                }
                changed.add(r);
                inForce.add(r.getSection() + "/" + r.getItemKey());
            }
            if (changed.isEmpty()) {
                return skipped.isEmpty() ? new Refused(NOTHING_TO_APPROVE) : new Done(List.of(), skipped);
            }
            return new Done(changed, skipped);
        }, done -> audit(tenant, door, "APPROVED", done, null, null, adminSub, adminName, why, requestId));
    }

    /** An admin removes a door's pack: every item is retired, with its history kept. */
    public Result remove(String tenant, String door, String reason, String adminSub, String adminName,
                         String requestId) {
        if (!validReason(reason)) {
            return new Invalid(BAD_REASON);
        }
        String why = reason.strip();
        String[] pack = new String[1];
        Integer[] version = new Integer[1];
        return write(tenant, (at) -> {
            List<IntentPackItemEntity> changed = new ArrayList<>();
            for (IntentPackItemEntity r : items.findByDoor(tenant, door)) {
                if (IntentPackItemEntity.RETIRED.equals(r.getStatus())) {
                    continue;
                }
                pack[0] = r.getPackName();
                version[0] = r.getPackVersion();
                r.setStatus(IntentPackItemEntity.RETIRED);
                r.setVersion(r.getVersion() + 1);
                stamp(r, at, adminSub, adminName, why);
                clearSuspension(r);
                items.save(r);
                event(r, IntentPackEventEntity.REMOVED, at, adminSub, adminName, why, null, null);
                changed.add(r);
            }
            if (changed.isEmpty()) {
                return new Refused(NOTHING_TO_REMOVE);
            }
            return new Done(changed, Map.of());
        }, done -> audit(tenant, door, "REMOVED", done, pack[0], version[0], adminSub, adminName, why, requestId));
    }

    /** Why an item can't be approved for its labels, or null when every label it relies on decides now. */
    private static String missingLabels(IntentPackItemEntity r, LabelStore.TenantLabels deciding) {
        List<String> missing = new ArrayList<>();
        String why = null;
        for (PackFile.Need n : needsOf(r)) {
            CapabilityType type = typeOf(n.protocol());
            boolean changed = !deciding.changedByKey(type, n.owner(), n.key()).isEmpty();
            if (changed || deciding.byKey(type, n.owner(), n.key()).isEmpty()) {
                missing.add(publicName(n.protocol(), n.owner(), n.key()));
                why = why != null ? why : (changed ? "its tool changed since its label was approved"
                        : "its label isn't approved");
            }
        }
        return missing.isEmpty() ? null : String.format(NEEDS_LABELS, String.join(", ", missing), why);
    }

    /** Approves one item in the open transaction: null when done, else why it can't be. */
    private String approveOne(IntentPackItemEntity r, LabelStore.TenantLabels deciding, LocalDateTime at,
                              String adminSub, String adminName, String reason) {
        String labelsMissing = missingLabels(r, deciding);
        if (labelsMissing != null) {
            return labelsMissing;
        }
        List<Bound> bound = new ArrayList<>();
        for (PackFile.Need n : needsOf(r)) {
            CapabilityType type = typeOf(n.protocol());
            String name = publicName(n.protocol(), n.owner(), n.key());
            List<StoredLabel> now = deciding.byKey(type, n.owner(), n.key());
            StoredLabel pick = now.stream().filter(s -> n.pin().equals(s.pin())).findFirst().orElse(now.get(0));
            bound.add(new Bound(n.protocol(), n.owner(), n.key(), pick.publicName() != null ? pick.publicName() : name,
                    pick.pinFormat(), pick.pin(), meaning(pick)));
        }
        r.setBound(json(bound));
        r.setStatus(IntentPackItemEntity.APPROVED);
        r.setVersion(r.getVersion() + 1);
        stamp(r, at, adminSub, adminName, reason);
        r.setApprovedAt(at);
        r.setApprovedBy(adminSub);
        r.setApprovedByName(adminName);
        clearSuspension(r);
        items.save(r);
        event(r, IntentPackEventEntity.APPROVED, at, adminSub, adminName, reason, r.getBound(), null,
                PackSection.WORDING.name().equals(r.getSection()) ? r.getBody() : null);
        return null;
    }

    // ── Editing a text's wording (build order step 54) ─────────────────────────────────────────────────────

    /**
     * An edited wording, checked as a pack file's would be: what keeps it from being saved, in plain words, and what an
     * admin should know before approving it.
     *
     * @param key      the text it words
     * @param text     the text, trimmed
     * @param textOne  its wording for one, trimmed, or null
     * @param problems what keeps it from being saved (none means it can be)
     * @param warnings what it leaves out that people would otherwise see
     */
    public record WordingCheck(WordingKey key, String text, String textOne, List<String> problems,
                               List<String> warnings) {

        public WordingCheck {
            problems = List.copyOf(problems);
            warnings = List.copyOf(warnings);
        }

        public boolean ok() {
            return problems.isEmpty();
        }

        /** The item's body for this wording, as a pack file would hold it. */
        ObjectNode body() {
            ObjectNode b = MAPPER.createObjectNode();
            b.put("text", text);
            if (textOne != null) {
                b.put("textOne", textOne);
            }
            return b;
        }
    }

    /**
     * Checks an edited wording of a text (build order step 54) with the checks a pack file's texts get (build order
     * steps 46 and 52): the text's length and lines, a wording for one only where the text counts, only the values the
     * gateway fills in for it, and none of the gateway's own details. It warns where the text leaves out a value
     * people would otherwise see.
     */
    public WordingCheck checkWording(WordingKey key, String title, String text, String textOne) {
        String t = text == null ? "" : text.strip();
        String one = textOne == null || textOne.isBlank() ? null : textOne.strip();
        List<String> problems = new ArrayList<>();
        if (t.isEmpty()) {
            problems.add(String.format(WRITE_TEXT, TEXT_MOST));
        } else if (t.length() > TEXT_MOST || CONTROL.matcher(t).find()) {
            problems.add(String.format(TEXT_TOO_LONG, TEXT_MOST));
        }
        if (one != null && !key.one()) {
            problems.add(NO_ONE);
            one = null;
        } else if (one != null && (one.length() > TEXT_MOST || CONTROL.matcher(one).find())) {
            problems.add(String.format(ONE_TOO_LONG, TEXT_MOST));
        }
        WordingCheck draft = new WordingCheck(key, t, one, List.of(), List.of());
        if (problems.isEmpty()) {
            ObjectNode body = draft.body();
            PackFile.Item item = new PackFile.Item(PackSection.WORDING, key.key(), title == null || title.isBlank()
                    ? key.key() : title, body, CanonicalJson.s256(CanonicalJson.bytes(body)), List.of());
            for (PackValidator.Finding f : PackValidator.alone(List.of(item), ceilings)) {
                if (f.refuses()) {
                    problems.add(f.text());
                }
            }
        }
        List<String> warnings = new ArrayList<>();
        for (String fill : new TreeSet<>(key.fills())) {
            String meaning = WordingKey.meaningOf(fill);
            if (!t.isEmpty() && !t.contains("{" + fill + "}")) {
                warnings.add(String.format(LEAVES_OUT, "{" + fill + "}", meaning));
            }
            if (one != null && !one.contains("{" + fill + "}") && !"limit".equals(fill) && !"count".equals(fill)) {
                warnings.add(String.format(LEAVES_OUT_ONE, "{" + fill + "}", meaning));
            }
        }
        return new WordingCheck(key, t, one, problems, warnings);
    }

    /**
     * What stops a waiting edit from being approved, checked again as it is approved: the gateway's checks, and its
     * limits, may have changed since it was saved. Empty when nothing does.
     */
    private List<String> waitingEditProblems(IntentPackItemEntity r) {
        if (PackSection.LIMIT.name().equals(r.getSection())) {
            return limitProblems(r, r.getProposedBody());
        }
        WordingCheck c = checkWaitingEdit(r);
        return c.ok() ? List.of() : c.problems();
    }

    /** Why a waiting edit can't be approved, in one line for the admin; the wording's, or the limit's. */
    private static String refusedEdit(IntentPackItemEntity r) {
        return PackSection.LIMIT.name().equals(r.getSection()) ? LIMIT_REFUSED : EDIT_REFUSED;
    }

    /** A waiting edit, checked again as it is approved: the gateway's checks may have changed since it was saved. */
    private WordingCheck checkWaitingEdit(IntentPackItemEntity r) {
        Optional<WordingKey> key = WordingKey.of(r.getItemKey());
        if (key.isEmpty()) {
            return new WordingCheck(null, "", null, List.of(NOT_WORDING), List.of());
        }
        try {
            JsonNode b = MAPPER.readTree(r.getProposedBody());
            return checkWording(key.get(), r.getTitle(), b.path("text").asText(null), b.path("textOne").asText(null));
        } catch (Exception e) {
            return new WordingCheck(key.get(), "", null, List.of(String.format(WRITE_TEXT, TEXT_MOST)), List.of());
        }
    }

    /**
     * An admin edits a text's wording on a door (build order step 54). A draft's text changes at once: it decides
     * nothing until an admin approves it. A text that is approved keeps showing while the edit waits beside it for an
     * admin's approval, so people never read words nobody approved. An edit that fails the checks is refused with what
     * to fix; an edit back to the approved text drops the waiting edit.
     */
    public Result editWording(String tenant, String door, UUID id, long expectedVersion, String text, String textOne,
                              String reason, String adminSub, String adminName, String requestId) {
        if (!validReason(reason)) {
            return new Invalid(BAD_REASON);
        }
        if (id == null) {
            return new NotFound();
        }
        String why = reason.strip();
        return write(tenant, (at) -> {
            IntentPackItemEntity r = items.findById(id).orElse(null);
            if (r == null || !tenant.equals(r.getWsTenantName()) || !door.equals(r.getDoorClientId())) {
                return new NotFound();
            }
            if (r.getVersion() != expectedVersion) {
                return new Conflict(r.getVersion());
            }
            if (IntentPackItemEntity.RETIRED.equals(r.getStatus())) {
                return new Refused(RETIRED_ITEM);
            }
            Optional<WordingKey> key = WordingKey.of(r.getItemKey());
            if (!PackSection.WORDING.name().equals(r.getSection()) || key.isEmpty()) {
                return new Refused(NOT_WORDING);
            }
            WordingCheck c = checkWording(key.get(), r.getTitle(), text, textOne);
            if (!c.ok()) {
                return new Refused(EDIT_REFUSED, c.problems());
            }
            ObjectNode body = c.body();
            byte[] canonical = CanonicalJson.bytes(body);
            String json = new String(canonical, java.nio.charset.StandardCharsets.UTF_8);
            String s256 = CanonicalJson.s256(canonical);
            if (!IntentPackItemEntity.APPROVED.equals(r.getStatus())) {
                if (s256.equals(r.getBodyS256())) {
                    return new Unchanged();
                }
                r.setBody(json);
                r.setBodyS256(s256);
                r.setVersion(r.getVersion() + 1);
                stamp(r, at, adminSub, adminName, why);
                items.save(r);
                event(r, IntentPackEventEntity.EDITED, at, adminSub, adminName, why, null, null, json);
                return new Done(List.of(r), Map.of());
            }
            if (s256.equals(r.getBodyS256())) {
                if (!r.hasProposal()) {
                    return new Unchanged();
                }
                String dropped = r.getProposedBody();
                clearProposal(r);
                r.setVersion(r.getVersion() + 1);
                stamp(r, at, adminSub, adminName, why);
                items.save(r);
                event(r, IntentPackEventEntity.EDIT_DROPPED, at, adminSub, adminName, why, null, null, dropped);
                return new Done(List.of(r), Map.of());
            }
            if (s256.equals(r.getProposedBodyS256())) {
                return new Unchanged();
            }
            r.setProposedBody(json);
            r.setProposedBodyS256(s256);
            r.setProposedAt(at);
            r.setProposedBy(cut(adminSub, 255));
            r.setProposedByName(cut(adminName, 255));
            r.setProposedReason(cut(why, 500));
            r.setVersion(r.getVersion() + 1);
            stamp(r, at, adminSub, adminName, why);
            items.save(r);
            event(r, IntentPackEventEntity.EDITED, at, adminSub, adminName, why, null, null, json);
            return new Done(List.of(r), Map.of());
        }, done -> audit(tenant, door, "EDITED", done, null, null, adminSub, adminName, why, requestId));
    }

    /** An admin drops an edit of an approved text that waits for approval; the approved text stays as it is. */
    public Result dropEdit(String tenant, String door, UUID id, long expectedVersion, String reason, String adminSub,
                           String adminName, String requestId) {
        if (!validReason(reason)) {
            return new Invalid(BAD_REASON);
        }
        if (id == null) {
            return new NotFound();
        }
        String why = reason.strip();
        return write(tenant, (at) -> {
            IntentPackItemEntity r = items.findById(id).orElse(null);
            if (r == null || !tenant.equals(r.getWsTenantName()) || !door.equals(r.getDoorClientId())) {
                return new NotFound();
            }
            if (r.getVersion() != expectedVersion) {
                return new Conflict(r.getVersion());
            }
            if (!r.hasProposal()) {
                return new Refused(NO_EDIT);
            }
            String dropped = r.getProposedBody();
            clearProposal(r);
            r.setVersion(r.getVersion() + 1);
            stamp(r, at, adminSub, adminName, why);
            items.save(r);
            event(r, IntentPackEventEntity.EDIT_DROPPED, at, adminSub, adminName, why, null, null, dropped);
            return new Done(List.of(r), Map.of());
        }, done -> audit(tenant, door, "EDIT_DROPPED", done, null, null, adminSub, adminName, why, requestId));
    }

    /** The most a limit may be at any door: the gateway's own (its ceiling); 0 for a key that isn't a limit. */
    public int ceilingOf(String key) {
        Integer c = ceilings.limits().get(key);
        return c == null ? 0 : c;
    }

    /**
     * What stops this content from being a limit item's number: it must keep the item's unit and be a whole number
     * from 1 to the gateway's own. Empty when nothing does.
     */
    private List<String> limitProblems(IntentPackItemEntity r, String json) {
        if (DoorLimits.unitOf(r.getItemKey()) == null) {
            return List.of(NOT_LIMIT);
        }
        String unit;
        try {
            unit = MAPPER.readTree(r.getBody()).path("unit").asText(null);
        } catch (Exception e) {
            unit = null;
        }
        if (unit == null || unit.isBlank()) {
            return List.of(LIMIT_UNREADABLE);
        }
        JsonNode b;
        try {
            b = json == null ? null : MAPPER.readTree(json);
        } catch (Exception e) {
            b = null;
        }
        int ceiling = ceilingOf(r.getItemKey());
        JsonNode v = b == null ? null : b.path("value");
        if (v == null || !v.isIntegralNumber() || !v.canConvertToInt() || v.asInt() < 1 || v.asInt() > ceiling) {
            return List.of(String.format(LIMIT_RANGE, ceiling));
        }
        String editUnit = b.path("unit").asText(null);
        if (!unit.equals(editUnit)) {
            return List.of(String.format(LIMIT_UNIT_CHANGED, unit, editUnit == null ? "nothing" : editUnit));
        }
        return List.of();
    }

    /**
     * An admin sets a limit's number on a door (build order step 62), within the gateway's own: the same rules as a
     * text's wording. A draft's number changes at once: it decides nothing until an admin approves it. An approved
     * limit keeps deciding while the edit waits beside it for an admin's approval; an edit back to the approved number
     * drops the waiting edit. The limit keeps its unit; only its number changes.
     */
    public Result editLimit(String tenant, String door, UUID id, long expectedVersion, Integer value, String reason,
                            String adminSub, String adminName, String requestId) {
        if (!validReason(reason)) {
            return new Invalid(BAD_REASON);
        }
        if (id == null) {
            return new NotFound();
        }
        String why = reason.strip();
        return write(tenant, (at) -> {
            IntentPackItemEntity r = items.findById(id).orElse(null);
            if (r == null || !tenant.equals(r.getWsTenantName()) || !door.equals(r.getDoorClientId())) {
                return new NotFound();
            }
            if (r.getVersion() != expectedVersion) {
                return new Conflict(r.getVersion());
            }
            if (IntentPackItemEntity.RETIRED.equals(r.getStatus())) {
                return new Refused(RETIRED_ITEM);
            }
            if (!PackSection.LIMIT.name().equals(r.getSection()) || DoorLimits.unitOf(r.getItemKey()) == null) {
                return new Refused(NOT_LIMIT);
            }
            String unit;
            try {
                unit = MAPPER.readTree(r.getBody()).path("unit").asText(null);
            } catch (Exception e) {
                unit = null;
            }
            if (unit == null || unit.isBlank()) {
                return new Refused(LIMIT_UNREADABLE);
            }
            ObjectNode body = MAPPER.createObjectNode();
            if (value != null) {
                body.put("value", value.intValue());
            }
            body.put("unit", unit);
            byte[] canonical = CanonicalJson.bytes(body);
            String json = new String(canonical, java.nio.charset.StandardCharsets.UTF_8);
            List<String> problems = limitProblems(r, json);
            if (!problems.isEmpty()) {
                return new Refused(LIMIT_REFUSED, problems);
            }
            String s256 = CanonicalJson.s256(canonical);
            if (!IntentPackItemEntity.APPROVED.equals(r.getStatus())) {
                if (s256.equals(r.getBodyS256())) {
                    return new Unchanged();
                }
                r.setBody(json);
                r.setBodyS256(s256);
                r.setVersion(r.getVersion() + 1);
                stamp(r, at, adminSub, adminName, why);
                items.save(r);
                event(r, IntentPackEventEntity.EDITED, at, adminSub, adminName, why, null, null, json);
                return new Done(List.of(r), Map.of());
            }
            if (s256.equals(r.getBodyS256())) {
                if (!r.hasProposal()) {
                    return new Unchanged();
                }
                String dropped = r.getProposedBody();
                clearProposal(r);
                r.setVersion(r.getVersion() + 1);
                stamp(r, at, adminSub, adminName, why);
                items.save(r);
                event(r, IntentPackEventEntity.EDIT_DROPPED, at, adminSub, adminName, why, null, null, dropped);
                return new Done(List.of(r), Map.of());
            }
            if (s256.equals(r.getProposedBodyS256())) {
                return new Unchanged();
            }
            r.setProposedBody(json);
            r.setProposedBodyS256(s256);
            r.setProposedAt(at);
            r.setProposedBy(cut(adminSub, 255));
            r.setProposedByName(cut(adminName, 255));
            r.setProposedReason(cut(why, 500));
            r.setVersion(r.getVersion() + 1);
            stamp(r, at, adminSub, adminName, why);
            items.save(r);
            event(r, IntentPackEventEntity.EDITED, at, adminSub, adminName, why, null, null, json);
            return new Done(List.of(r), Map.of());
        }, done -> audit(tenant, door, "EDITED", done, null, null, adminSub, adminName, why, requestId));
    }

    /** An edited wording, checked, with samples of it as people would read it (none when it can't be saved). */
    public record Preview(WordingCheck check, List<WordingSamples.Sample> samples) {
    }

    /**
     * What an edit of a door's text would read like (build order step 54): the checks it gets when saved, and samples
     * in the door's words with the edit in place. Empty when the door has no such text.
     *
     * @param doorName    the door's name, as {door} reads
     * @param room     how many values an open request may look up at the door, as its limits in force say (build
     *                 order step 62)
     */
    public Optional<Preview> preview(String tenant, String door, String doorName, UUID id, String text,
                                     String textOne, long room) {
        Optional<IntentPackItemEntity> found = item(tenant, id).filter(r -> door.equals(r.getDoorClientId())
                && !IntentPackItemEntity.RETIRED.equals(r.getStatus())
                && PackSection.WORDING.name().equals(r.getSection()));
        if (found.isEmpty() || WordingKey.of(found.get().getItemKey()).isEmpty()) {
            return Optional.empty();
        }
        IntentPackItemEntity r = found.get();
        WordingKey key = WordingKey.of(r.getItemKey()).get();
        WordingCheck c = checkWording(key, r.getTitle(), text, textOne);
        if (!c.ok()) {
            return Optional.of(new Preview(c, List.of()));
        }
        DoorPack p = door(tenant, door);
        Wording w = wordingOf(p).named(doorName).with(key, new Wording.Text(c.text(), c.textOne()));
        return Optional.of(new Preview(c, WordingSamples.of(key, w, directionsOf(p), room)));
    }

    /** The directions a door's pack names for its changes, as it names them, in the pack's order. */
    static List<String> directionsOf(DoorPack p) {
        Set<String> out = new LinkedHashSet<>();
        for (ItemView i : p.items()) {
            if (i.section() != PackSection.ACTION) {
                continue;
            }
            try {
                JsonNode d = MAPPER.readTree(i.row().getBody()).get("directions");
                if (d != null && d.isObject()) {
                    d.fieldNames().forEachRemaining(out::add);
                }
            } catch (Exception e) {
                // Left out: the samples use plain stand-ins.
            }
        }
        return List.copyOf(out);
    }

    /** The text a shipped pack gives an item, as stored, or null when the pack file has none (or isn't shipped). */
    public String shippedBody(IntentPackItemEntity r) {
        return files.find(r.getPackName()).filter(f -> f.packVersion() == r.getPackVersion())
                .flatMap(f -> f.items().stream().filter(i -> i.section().name().equals(r.getSection())
                        && i.key().equals(r.getItemKey())).findFirst())
                .map(PackFile.Item::bodyJson).orElse(null);
    }

    /**
     * Applies a waiting edit as an admin approves it: its wording becomes the text in force. Anything that would refuse
     * the approval is checked before the item changes, so a refused edit leaves the item exactly as it was.
     */
    private String approveEdit(IntentPackItemEntity r, LabelStore.TenantLabels deciding, LocalDateTime at,
                               String adminSub, String adminName, String reason) {
        String labelsMissing = missingLabels(r, deciding);
        if (labelsMissing != null) {
            return labelsMissing;
        }
        r.setBody(r.getProposedBody());
        r.setBodyS256(r.getProposedBodyS256());
        clearProposal(r);
        return approveOne(r, deciding, at, adminSub, adminName, reason);
    }

    private static void clearProposal(IntentPackItemEntity r) {
        r.setProposedBody(null);
        r.setProposedBodyS256(null);
        r.setProposedAt(null);
        r.setProposedBy(null);
        r.setProposedByName(null);
        r.setProposedReason(null);
    }

    // ── The development setup ───────────────────────────────────────────────────────────────────────────────

    /**
     * Development only: installs the named shipped pack on the default door unless the door has ever had a pack, and
     * approves every item the setup installed whose labels decide, recorded as the development setup. A pack an
     * admin removed is never installed again, and an item an admin approved or installed is never touched.
     *
     * @return how many items were installed and approved
     */
    public int[] devSeed(String tenant, String door, String packName) {
        Optional<PackFile> file = files.find(packName);
        if (file.isEmpty() || tenant == null || door == null) {
            return new int[]{0, 0};
        }
        String reasonInstall = "Installed by the development setup from the shipped " + packName + " pack.";
        String reasonApprove = "Its labels decide; approved automatically by the development setup.";
        List<IntentPackItemEntity> before = items.findByDoor(tenant, door);
        int installed = 0;
        if (before.isEmpty()) {
            Result r = install(tenant, door, packName, reasonInstall, SYSTEM, DEV_ACTOR, null);
            if (r instanceof Done d) {
                installed = d.changed().size();
            }
        }
        int approved = 0;
        LabelStore.TenantLabels deciding = labels.deciding(tenant);
        Map<UUID, Long> mine = new LinkedHashMap<>();
        List<IntentPackItemEntity> rows = new ArrayList<>();
        for (IntentPackItemEntity r : items.findByDoor(tenant, door)) {
            if (!IntentPackItemEntity.RETIRED.equals(r.getStatus())) {
                rows.add(r);
            }
        }
        List<ItemView> views = views(tenant, rows, deciding);
        for (int k = 0; k < rows.size(); k++) {
            IntentPackItemEntity r = rows.get(k);
            if (!packName.equals(r.getPackName()) || !SYSTEM.equals(r.getChangedBy())) {
                continue;
            }
            ItemView v = views.get(k);
            // An item waiting for its approval item goes with it: approving several approves approval items first.
            if (v.state() != State.IN_FORCE && v.refusal() == null && (v.canApprove() || v.waitsFor() != null)) {
                mine.put(r.getId(), r.getVersion());
            }
        }
        if (!mine.isEmpty()) {
            Result r = approveAll(tenant, door, mine, reasonApprove, SYSTEM, DEV_ACTOR, null);
            if (r instanceof Done d) {
                approved = d.changed().size();
            }
        }
        return new int[]{installed, approved};
    }

    // ── Upkeep: when items stop and start deciding ──────────────────────────────────────────────────────────

    /** Records which approved items stopped or started deciding since the last look. Never throws. */
    @Scheduled(fixedDelayString = "${ws.gateway.intent.packs.upkeep-ms:10000}",
            initialDelayString = "${ws.gateway.intent.packs.upkeep-ms:10000}")
    public void upkeep() {
        if (!backgroundJobs) {
            return;
        }
        List<String> tenants;
        try {
            tenants = items.tenantsWithApproved();
        } catch (RuntimeException e) {
            log.warn("Config pack upkeep couldn't list the tenants ({})", e.getClass().getSimpleName());
            return;
        }
        for (String tenant : tenants) {
            try {
                upkeep(tenant);
            } catch (RuntimeException e) {
                log.warn("Config pack upkeep for tenant '{}' couldn't finish ({}); it runs again shortly", tenant,
                        e.getClass().getSimpleName());
            }
        }
    }

    /** One tenant's upkeep: how many items stopped and how many started deciding. */
    public int[] upkeep(String tenant) {
        int[] counts = new int[2];
        Map<String, List<String[]>> notes = new LinkedHashMap<>();
        Result r = write(tenant, (at) -> {
            LabelStore.TenantLabels deciding = labels.deciding(tenant);
            List<IntentPackItemEntity> changed = new ArrayList<>();
            Map<String, List<IntentPackItemEntity>> byDoor = new LinkedHashMap<>();
            for (IntentPackItemEntity row : items.findByTenant(tenant)) {
                if (!IntentPackItemEntity.RETIRED.equals(row.getStatus())) {
                    byDoor.computeIfAbsent(row.getDoorClientId(), d -> new ArrayList<>()).add(row);
                }
            }
            for (List<IntentPackItemEntity> mine : byDoor.values()) {
                if (mine.stream().noneMatch(x -> IntentPackItemEntity.APPROVED.equals(x.getStatus()))) {
                    continue;
                }
                List<ItemView> views = views(tenant, mine, deciding);
                for (int k = 0; k < mine.size(); k++) {
                    IntentPackItemEntity row = mine.get(k);
                    if (!IntentPackItemEntity.APPROVED.equals(row.getStatus())) {
                        continue;
                    }
                    ItemView v = views.get(k);
                    String cause = v.state() == State.SUSPENDED ? v.cause() : null;
                    String text = v.state() == State.SUSPENDED ? v.causeText() : null;
                    String was = row.getSuspendedCause();
                    if (Objects.equals(was, cause)) {
                        continue;
                    }
                    if (cause != null) {
                        row.setSuspendedCause(cause);
                        row.setSuspendedSince(at);
                        row.setSuspendedDetail(cut(text, 300));
                        // The gateway's sentence is the entry's reason; the cause code says which kind of stop it was.
                        event(row, IntentPackEventEntity.SUSPENDED, at, SYSTEM, null, cut(text, 500), null, cause);
                        if (was == null) {
                            counts[0]++;
                            notes.computeIfAbsent(row.getDoorClientId(), d -> new ArrayList<>())
                                    .add(new String[]{"SUSPENDED", row.getTitle(), text});
                        }
                    } else {
                        clearSuspension(row);
                        event(row, IntentPackEventEntity.RESUMED, at, SYSTEM, null, resumedWhy(was), null, null);
                        counts[1]++;
                        notes.computeIfAbsent(row.getDoorClientId(), d -> new ArrayList<>())
                                .add(new String[]{"RESUMED", row.getTitle(), null});
                    }
                    items.save(row);
                    changed.add(row);
                }
            }
            return changed.isEmpty() ? new Unchanged() : new Done(changed, Map.of());
        }, done -> notes.forEach((door, list) -> {
            List<GatewayAuditService.PackItemNote> stopped = list.stream().filter(n -> n[0].equals("SUSPENDED"))
                    .map(n -> new GatewayAuditService.PackItemNote(n[1], n[2])).toList();
            List<GatewayAuditService.PackItemNote> back = list.stream().filter(n -> n[0].equals("RESUMED"))
                    .map(n -> new GatewayAuditService.PackItemNote(n[1], null)).toList();
            if (!stopped.isEmpty()) {
                safeAudit(() -> audit.auditIntentPackItemsState(tenant, door, true, stopped));
            }
            if (!back.isEmpty()) {
                safeAudit(() -> audit.auditIntentPackItemsState(tenant, door, false, back));
            }
        }));
        if (r instanceof Unavailable) {
            throw new IllegalStateException("the config pack store couldn't be written");
        }
        return counts;
    }

    /** Why an item decides again, for its history: what had stopped it is gone. */
    static String resumedWhy(String was) {
        if (FAILS_CHECKS.equals(was)) {
            return "It passes the gateway's checks again.";
        }
        if (APPROVAL_NOT_IN_FORCE.equals(was)) {
            return "The approval item it decides with is in force again.";
        }
        if (KIND_NOT_IN_FORCE.equals(was)) {
            return "The kinds of value it reads are in force again.";
        }
        if (FORM_NOT_IN_FORCE.equals(was)) {
            return "The request forms its steps use are in force again.";
        }
        return "Every label it relies on decides as when it was approved.";
    }

    // ── Helpers ─────────────────────────────────────────────────────────────────────────────────────────────

    /** Runs one change in its own transaction, under the tenant's pack lock; then forgets the cache and audits. */
    private Result write(String tenant, Function<LocalDateTime, Result> change, java.util.function.Consumer<Done> after) {
        LocalDateTime at = LocalDateTime.ofInstant(clock.instant(), ZoneOffset.UTC);
        Result result;
        try {
            result = transactions.execute(status -> {
                items.holdTenantChanges("intent-pack:" + tenant);
                Result r = change.apply(at);
                if (!(r instanceof Done d) || d.changed().isEmpty()) {
                    status.setRollbackOnly();
                }
                return r;
            });
        } catch (RuntimeException e) {
            log.warn("A config pack change for tenant '{}' couldn't be saved ({})", tenant,
                    e.getClass().getSimpleName());
            forget(tenant);
            return new Unavailable();
        }
        forget(tenant);
        if (result instanceof Done d && !d.changed().isEmpty() && after != null) {
            after.accept(d);
        }
        return result == null ? new Unavailable() : result;
    }

    private void audit(String tenant, String door, String kind, Done done, String pack, Integer version,
                       String adminSub, String adminName, String reason, String requestId) {
        IntentPackItemEntity first = done.changed().get(0);
        String packName = pack != null ? pack : first.getPackName();
        int packVersion = version != null ? version : first.getPackVersion();
        List<String> titles = done.changed().stream().map(IntentPackItemEntity::getTitle).toList();
        safeAudit(() -> audit.auditIntentPackChanged(tenant, door, packName, packVersion, kind, titles,
                done.skipped(), adminSub, adminName, reason, requestId));
    }

    private static void safeAudit(Runnable r) {
        try {
            r.run();
        } catch (RuntimeException e) {
            log.warn("A config pack change couldn't be written to the audit trail ({})", e.getClass().getSimpleName());
        }
    }

    private void event(IntentPackItemEntity r, String kind, LocalDateTime at, String actor, String actorName,
                       String reason, String bound, String cause) {
        event(r, kind, at, actor, actorName, reason, bound, cause, null);
    }

    private void event(IntentPackItemEntity r, String kind, LocalDateTime at, String actor, String actorName,
                       String reason, String bound, String cause, String body) {
        events.save(IntentPackEventEntity.builder()
                .id(UUID.randomUUID())
                .itemId(r.getId())
                .wsTenantName(r.getWsTenantName())
                .doorClientId(r.getDoorClientId())
                .packName(r.getPackName())
                .packVersion(r.getPackVersion())
                .kind(kind)
                .itemVersion(r.getVersion())
                .bodyS256(r.getBodyS256())
                .bound(bound)
                .cause(cause)
                .body(body)
                .actor(cut(actor, 255))
                .actorName(cut(actorName, 255))
                .actorKind(SYSTEM.equals(actor) ? IntentPackEventEntity.SYSTEM : IntentPackEventEntity.ADMIN)
                .reason(cut(reason == null ? "" : reason, 500))
                .at(at)
                .build());
    }

    private static void stamp(IntentPackItemEntity r, LocalDateTime at, String sub, String name, String reason) {
        r.setChangedAt(at);
        r.setChangedBy(cut(sub, 255));
        r.setChangedByName(cut(name, 255));
        r.setReason(cut(reason == null ? "" : reason, 500));
    }

    private static void clearSuspension(IntentPackItemEntity r) {
        r.setSuspendedCause(null);
        r.setSuspendedSince(null);
        r.setSuspendedDetail(null);
    }

    static List<PackFile.Need> needsOf(IntentPackItemEntity r) {
        try {
            return r.getNeeds() == null ? List.of() : MAPPER.readValue(r.getNeeds(), NEEDS);
        } catch (Exception e) {
            throw new IllegalStateException("A stored config pack item's labels can't be read", e);
        }
    }

    static List<Bound> boundOf(IntentPackItemEntity r) {
        try {
            return r.getBound() == null ? List.of() : MAPPER.readValue(r.getBound(), BOUNDS);
        } catch (Exception e) {
            throw new IllegalStateException("A stored config pack item's approval can't be read", e);
        }
    }

    private static String json(Object value) {
        return new String(CanonicalJson.bytes(value), java.nio.charset.StandardCharsets.UTF_8);
    }

    static CapabilityType typeOf(String protocol) {
        return "A2A".equals(protocol) ? CapabilityType.SKILL : CapabilityType.TOOL;
    }

    /** The name the gateway publishes a tool or skill under: {@code <server>_<tool>}, or {@code <agent>.<skill>}. */
    static String publicName(String protocol, String owner, String key) {
        return "A2A".equals(protocol) ? owner + "." + key : owner + "_" + key;
    }

    /**
     * The fingerprint of what a label says: every part of its content except the note people read, with its risk tier
     * and the tool it belongs to. Its tool version is left out, so a tool whose wording alone changed keeps it.
     */
    public static String meaning(StoredLabel s) {
        Map<String, Object> m = new LinkedHashMap<>();
        ToolLabel l = s.label();
        if (l != null) {
            for (RecordComponent c : ToolLabel.class.getRecordComponents()) {
                if (c.getName().equals("note")) {
                    continue;
                }
                try {
                    Object v = c.getAccessor().invoke(l);
                    m.put(c.getName(), v == null ? null : v instanceof Enum<?> e ? e.name() : v);
                } catch (ReflectiveOperationException e) {
                    throw new IllegalStateException("A label's content can't be read", e);
                }
            }
        }
        m.put("riskTier", s.riskTier() == null ? null : s.riskTier().name());
        m.put("protocol", s.protocol());
        m.put("owner", s.owner());
        m.put("key", s.key());
        return CanonicalJson.s256(CanonicalJson.bytes(m));
    }

    static String cut(String s, int max) {
        return s == null || s.length() <= max ? s : s.substring(0, max);
    }
}
