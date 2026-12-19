package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.service.ToolLabelCatalog;
import com.ws.wsAgenticSecurityGateway.intent.setup.SetupReviewService.Review;
import com.ws.wsAgenticSecurityGateway.intent.setup.SetupReviewService.Status;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.data.domain.PageRequest;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Supplier;

/**
 * The two marks admins set on agents and servers (build order step 39; engine plan section 6, "Who may approve setup
 * changes", and "Agent handovers"): an agent that acts only through the gateway, so work handed to it runs without a
 * card, and a server whose own words about its tools are trusted, so drafts they agree on are sure.
 *
 * <p>Setting a mark loosens what the gateway lets through, so it always waits for a second admin, as a waiting change
 * in the same inbox as label loosenings (build order step 38): the admin who asked can't approve it, it is checked
 * again when approved, and it expires after {@link IntentPendingChangeEntity#WAIT_DAYS} days, so a customer with one
 * admin keeps every agent and server unmarked. Taking a mark away tightens, so one admin does it, at once.
 *
 * <p>A mark is bound to the address its agent or server had when it was asked for, the way labels are (build order
 * step 35): an agent or server that moved isn't marked until two admins mark it again there. Whether an agent is marked
 * is read on every handover, from a copy kept per tenant and read again at most every
 * {@code ws.gateway.intent.labels.refresh-ms}, and at once after a change on this gateway copy. When the marks can't be
 * read, nothing counts as marked (the stricter answer).
 */
@Slf4j
@Service
public class TrustMarks {

    /** The marks as the API names them. */
    public static final String GATEWAY_ONLY_WORD = "gateway-only";
    public static final String TRUSTED_SERVER_WORD = "trusted-server";

    static final String A2A = "A2A";
    static final String MCP = "MCP";

    static final String BAD_KIND = "Choose which mark: acting only through the gateway, for an agent, or trusted, for "
            + "a server.";
    static final String NO_AGENT = "The gateway doesn't know an agent of that name here.";
    static final String NO_SERVER = "The gateway doesn't know a server of that name here.";
    static final String NO_ADDRESS = "The gateway can't tell where this %s is reached right now, so a mark can't be "
            + "bound to its address. Try again once it is connected.";
    static final String ALREADY_GATEWAY_ONLY = "This agent is already marked as acting only through the gateway at "
            + "its address.";
    static final String ALREADY_TRUSTED = "This server is already marked trusted at its address.";
    static final String MARK_WAITING = "A mark for this %s already waits for a second admin, asked by %s. Withdraw it, "
            + "or wait for the decision.";
    static final String WAITS_GATEWAY_ONLY = "Marking an agent as acting only through the gateway lets work be handed "
            + "to it without a card, so a second admin must approve it. Until then nothing changes.";
    static final String WAITS_TRUSTED = "Marking a server trusted lets the gateway count what it says about its tools, "
            + "so a second admin must approve it. Until then nothing changes.";
    static final String MOVED = "The %s moved to another address since the mark was asked for.";
    static final String GONE = "The %s isn't connected here any more.";
    static final String MARKED_MEANWHILE = "It was marked meanwhile.";
    static final String NO_SUCH_MARK = "There is no such mark.";
    static final String NOT_ACTIVE = "This mark was already taken away.";
    static final String BAD_REMOVE_REASON = "Keep the reason to 500 characters, in plain text.";
    static final String SET_AGAIN = "Marked again for the address it has now.";

    /** How many past marks of one agent or server the list shows. */
    static final int HISTORY = 5;

    private static final ObjectMapper JSON = new ObjectMapper();

    private final IntentTrustMarkRepository marks;
    private final IntentPendingChangeRepository changes;
    private final IntentCapabilitySnapshotRepository snapshots;
    private final ToolLabelCatalog catalog;
    private final TransactionTemplate tx;
    private final long refreshNanos;
    private final Map<String, Held> cache = new ConcurrentHashMap<>();
    private ApplicationEventPublisher events;
    private SetupService.OwnerFacts owners;

    /** A tenant's active marks as last read. */
    private record Held(List<IntentTrustMarkEntity> active, long loadedAt) {
    }

    /** A trusted-server mark was set or taken away: its server's drafts are written again. */
    public record Changed(String tenant, String kind, String protocol, String owner) {
    }

    public TrustMarks(IntentTrustMarkRepository marks, IntentPendingChangeRepository changes,
                      IntentCapabilitySnapshotRepository snapshots, ToolLabelCatalog catalog,
                      PlatformTransactionManager transactions, IntentProperties properties) {
        this.marks = marks;
        this.changes = changes;
        this.snapshots = snapshots;
        this.catalog = catalog;
        this.tx = transactions == null ? null : new TransactionTemplate(transactions);
        IntentProperties.Labels l = properties == null ? null : properties.getLabels();
        long ms = l == null ? 5000 : Math.max(0, l.getRefreshMs());
        this.refreshNanos = ms * 1_000_000L;
    }

    @Autowired(required = false)
    void setEvents(ApplicationEventPublisher events) {
        this.events = events;
    }

    @Autowired(required = false)
    void setOwners(SetupService.OwnerFacts owners) {
        this.owners = owners;
    }

    // ── Reading ─────────────────────────────────────────────────────────────────────────────────────────────────

    /**
     * Whether two admins marked this agent as acting only through the gateway, for the address it is reached at now.
     * False when it isn't, when its address can't be told, and when the marks can't be read. Never throws.
     */
    public boolean gatewayOnly(String tenant, String protocol, String owner) {
        if (tenant == null || protocol == null || owner == null) {
            return false;
        }
        try {
            Optional<IntentTrustMarkEntity> m = active(tenant, IntentTrustMarkEntity.GATEWAY_ONLY, protocol, owner);
            if (m.isEmpty()) {
                return false;
            }
            String address = catalog.addressOf(tenant, protocol, owner);
            return address != null && address.equals(m.get().getEndpointS256());
        } catch (RuntimeException e) {
            log.warn("Marks of tenant '{}' couldn't be read ({}); '{}' counts as not marked", tenant,
                    e.getClass().getSimpleName(), owner);
            return false;
        }
    }

    private Optional<IntentTrustMarkEntity> active(String tenant, String kind, String protocol, String owner) {
        long now = System.nanoTime();
        Held held = cache.get(tenant);
        if (held == null || now - held.loadedAt() >= refreshNanos) {
            held = new Held(List.copyOf(marks.findByWsTenantNameAndStatus(tenant, IntentTrustMarkEntity.ACTIVE)), now);
            cache.put(tenant, held);
        }
        return held.active().stream().filter(m -> kind.equals(m.getKind()) && protocol.equals(m.getProtocol())
                && owner.equals(m.getOwnerName())).findFirst();
    }

    /** A mark changed on this gateway copy: the next read sees it. */
    public void forget(String tenant) {
        if (tenant != null) {
            cache.remove(tenant);
        }
    }

    // ── Asking for a mark ───────────────────────────────────────────────────────────────────────────────────────

    /** The fixed id a waiting change for one agent's or server's mark is kept under: one waits per agent or server. */
    public static UUID subjectOf(String kind, String protocol, String owner) {
        return UUID.nameUUIDFromBytes(("intent-trust-mark\u0000" + kind + '\u0000' + protocol + '\u0000' + owner)
                .getBytes(StandardCharsets.UTF_8));
    }

    /** The mark kind the API names, or null. */
    static String kindOf(String word) {
        if (word == null) {
            return null;
        }
        return switch (word.strip().toLowerCase(Locale.ROOT)) {
            case GATEWAY_ONLY_WORD -> IntentTrustMarkEntity.GATEWAY_ONLY;
            case TRUSTED_SERVER_WORD -> IntentTrustMarkEntity.TRUSTED_SERVER;
            default -> null;
        };
    }

    static String wordOf(String kind) {
        return IntentTrustMarkEntity.GATEWAY_ONLY.equals(kind) ? GATEWAY_ONLY_WORD : TRUSTED_SERVER_WORD;
    }

    static String changeKindOf(String kind) {
        return IntentTrustMarkEntity.GATEWAY_ONLY.equals(kind) ? IntentPendingChangeEntity.MARK_GATEWAY_ONLY
                : IntentPendingChangeEntity.MARK_TRUSTED_SERVER;
    }

    static String markKindOf(String changeKind) {
        if (changeKind == null) {
            return null;
        }
        return switch (changeKind) {
            case IntentPendingChangeEntity.MARK_GATEWAY_ONLY -> IntentTrustMarkEntity.GATEWAY_ONLY;
            case IntentPendingChangeEntity.MARK_TRUSTED_SERVER -> IntentTrustMarkEntity.TRUSTED_SERVER;
            default -> null;
        };
    }

    /** Whether a waiting change sets a mark. */
    public static boolean isMark(IntentPendingChangeEntity c) {
        return c != null && markKindOf(c.getKind()) != null;
    }

    private static String protocolOf(String kind) {
        return IntentTrustMarkEntity.GATEWAY_ONLY.equals(kind) ? A2A : MCP;
    }

    private static String whatOf(String kind) {
        return IntentTrustMarkEntity.GATEWAY_ONLY.equals(kind) ? "agent" : "server";
    }

    /**
     * One admin asks to mark an agent as acting only through the gateway, or a server as trusted: it waits for a
     * second admin, bound to the address the agent or server is reached at now. Nothing changes until then.
     */
    public Review ask(String tenant, String kindWord, String owner, String reason, String actor, String actorSub,
                      Instant now) {
        String kind = kindOf(kindWord);
        if (kind == null) {
            return Review.refused(Status.BAD_REQUEST, BAD_KIND);
        }
        String why = reason == null ? null : reason.strip();
        if (why == null || !SetupReviewService.validReason(why)) {
            return Review.refused(Status.BAD_REQUEST, SetupReviewService.BAD_REASON);
        }
        String name = owner == null ? null : owner.strip();
        String protocol = protocolOf(kind);
        String what = whatOf(kind);
        if (name == null || name.isEmpty() || !known(tenant, protocol, name)) {
            return Review.refused(Status.NOT_FOUND, IntentTrustMarkEntity.GATEWAY_ONLY.equals(kind) ? NO_AGENT
                    : NO_SERVER);
        }
        String address = catalog.addressOf(tenant, protocol, name);
        if (address == null) {
            return Review.refused(Status.CONFLICT, String.format(NO_ADDRESS, what));
        }
        UUID subject = subjectOf(kind, protocol, name);
        try {
            return inTx(() -> {
                Optional<IntentTrustMarkEntity> now0 = marks.lockActive(tenant, kind, protocol, name);
                if (now0.isPresent() && address.equals(now0.get().getEndpointS256())) {
                    return Review.refused(Status.CONFLICT, IntentTrustMarkEntity.GATEWAY_ONLY.equals(kind)
                            ? ALREADY_GATEWAY_ONLY : ALREADY_TRUSTED);
                }
                Optional<IntentPendingChangeEntity> waiting = changes.findFirstByWsTenantNameAndKindAndSubjectIdAndStatus(
                        tenant, changeKindOf(kind), subject, IntentPendingChangeEntity.WAITING);
                if (waiting.isPresent()) {
                    return Review.refused(Status.CONFLICT, String.format(MARK_WAITING, what,
                            waiting.get().getRequestedBy()));
                }
                LocalDateTime at = utc(now);
                Map<String, Object> request = new LinkedHashMap<>();
                request.put("kind", kind);
                request.put("protocol", protocol);
                request.put("owner", name);
                request.put("endpointS256", address);
                request.put("reason", why);
                IntentPendingChangeEntity c = IntentPendingChangeEntity.builder()
                        .id(UUID.randomUUID())
                        .wsTenantName(tenant)
                        .kind(changeKindOf(kind))
                        .subjectId(subject)
                        .requestJson(json(request))
                        .summaryJson(json(summary(kind, protocol, name)))
                        .status(IntentPendingChangeEntity.WAITING)
                        .waitingSlot(1)
                        .requestedBy(actor)
                        .requestedBySub(actorSub)
                        .reason(why)
                        .requestedAt(at)
                        .expiresAt(at.plusDays(IntentPendingChangeEntity.WAIT_DAYS))
                        .build();
                changes.saveAndFlush(c);
                log.info("An admin asked to mark {} '{}' {}; it waits for a second admin", what, name,
                        IntentTrustMarkEntity.GATEWAY_ONLY.equals(kind) ? "as acting only through the gateway"
                                : "trusted");
                Map<String, Object> body = new LinkedHashMap<>();
                body.put("waiting", SetupReviewService.brief(c));
                body.put("change", SetupReviewService.view(c));
                return Review.waiting(IntentTrustMarkEntity.GATEWAY_ONLY.equals(kind) ? WAITS_GATEWAY_ONLY
                        : WAITS_TRUSTED, body);
            });
        } catch (DataIntegrityViolationException e) {
            return Review.refused(Status.CONFLICT, String.format(MARK_WAITING, what, "another admin"));
        }
    }

    /** What the second admin is asked to approve, in plain words. */
    static Map<String, Object> summary(String kind, String protocol, String owner) {
        boolean agent = IntentTrustMarkEntity.GATEWAY_ONLY.equals(kind);
        Map<String, Object> mark = new LinkedHashMap<>();
        mark.put("kind", wordOf(kind));
        mark.put("protocol", protocol);
        mark.put("owner", owner);
        mark.put("what", agent ? "agent" : "server");
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("mark", mark);
        m.put("title", agent ? "Mark the agent '" + owner + "' as acting only through the gateway"
                : "Mark the server '" + owner + "' as trusted");
        m.put("effect", agent
                ? "Work handed to this agent then runs without a card, since the gateway checks every step it takes. "
                + "Any admin can take the mark away at once."
                : "What this server says about its tools then counts as checked, so drafts its own words agree on are "
                + "sure, and its tools that only read can be approved together. Any admin can take the mark away at "
                + "once.");
        m.put("secondAdminText", agent ? WAITS_GATEWAY_ONLY : WAITS_TRUSTED);
        return m;
    }

    /** Whether the gateway keeps what this agent or server declares, here. */
    private boolean known(String tenant, String protocol, String owner) {
        for (Object[] r : snapshots.ownerAddresses(tenant)) {
            if (protocol.equals(r[0]) && owner.equals(r[1])) {
                return true;
            }
        }
        return false;
    }

    // ── A second admin's decision (inside the inbox's transaction) ──────────────────────────────────────────────

    /** What the change asked for. */
    record Asked(String kind, String protocol, String owner, String endpointS256, String reason) {
    }

    static Asked asked(IntentPendingChangeEntity c) {
        try {
            @SuppressWarnings("unchecked")
            Map<String, Object> m = JSON.readValue(c.getRequestJson(), Map.class);
            return new Asked((String) m.get("kind"), (String) m.get("protocol"), (String) m.get("owner"),
                    (String) m.get("endpointS256"), (String) m.get("reason"));
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("A waiting change can't be read back", e);
        }
    }

    /**
     * Why a waiting mark change no longer applies as it was asked, in the words a second admin reads, or empty when it
     * still does: the agent or server moved or is gone, or it was marked meanwhile.
     */
    Optional<String> moved(IntentPendingChangeEntity c) {
        Asked a = asked(c);
        String what = whatOf(a.kind());
        if (!known(c.getWsTenantName(), a.protocol(), a.owner())) {
            return Optional.of(String.format(GONE, what));
        }
        String address = catalog.addressOf(c.getWsTenantName(), a.protocol(), a.owner());
        if (address == null || !address.equals(a.endpointS256())) {
            return Optional.of(String.format(MOVED, what));
        }
        Optional<IntentTrustMarkEntity> now = marks.findByWsTenantNameAndStatus(c.getWsTenantName(),
                IntentTrustMarkEntity.ACTIVE).stream().filter(m -> a.kind().equals(m.getKind())
                && a.protocol().equals(m.getProtocol()) && a.owner().equals(m.getOwnerName())).findFirst();
        if (now.isPresent() && address.equals(now.get().getEndpointS256())) {
            return Optional.of(MARKED_MEANWHILE);
        }
        return Optional.empty();
    }

    /**
     * Sets the mark a waiting change asked for, after checking it again: the asker as who asked, the second admin as
     * who approved. A mark the agent or server had at an older address is taken away. Runs in the caller's transaction,
     * with the change held; the caller marks the change decided. Returns the mark set, or empty with why it no longer
     * applies.
     */
    Applied apply(IntentPendingChangeEntity c, String actor, String actorSub, String note, Instant now) {
        Optional<String> why = moved(c);
        if (why.isPresent()) {
            return new Applied(null, why.get());
        }
        Asked a = asked(c);
        LocalDateTime at = utc(now);
        marks.lockActive(c.getWsTenantName(), a.kind(), a.protocol(), a.owner()).ifPresent(old -> {
            old.setStatus(IntentTrustMarkEntity.REMOVED);
            old.setActiveSlot(null);
            old.setRemovedBy(actor);
            old.setRemovedBySub(actorSub);
            old.setRemovedAt(at);
            old.setRemovedReason(SET_AGAIN);
            marks.saveAndFlush(old);
        });
        IntentTrustMarkEntity m = IntentTrustMarkEntity.builder()
                .id(UUID.randomUUID())
                .wsTenantName(c.getWsTenantName())
                .kind(a.kind())
                .protocol(a.protocol())
                .ownerName(a.owner())
                .endpointS256(a.endpointS256())
                .status(IntentTrustMarkEntity.ACTIVE)
                .activeSlot(1)
                .reason(a.reason())
                .requestedBy(c.getRequestedBy())
                .requestedBySub(c.getRequestedBySub())
                .approvedBy(actor)
                .approvedBySub(actorSub)
                .approvalNote(note)
                .setAt(at)
                .changeId(c.getId())
                .build();
        marks.saveAndFlush(m);
        log.info("A second admin marked {} '{}' {}", whatOf(a.kind()), a.owner(),
                IntentTrustMarkEntity.GATEWAY_ONLY.equals(a.kind()) ? "as acting only through the gateway"
                        : "trusted");
        return new Applied(m, null);
    }

    /** What setting a mark did: the mark, or why it no longer applies. */
    record Applied(IntentTrustMarkEntity mark, String stale) {
    }

    /** After a mark change is committed: this copy reads marks again, and a trusted server's drafts are rewritten. */
    void changed(String tenant, String kind, String protocol, String owner) {
        forget(tenant);
        if (events != null && IntentTrustMarkEntity.TRUSTED_SERVER.equals(kind)) {
            try {
                events.publishEvent(new Changed(tenant, kind, protocol, owner));
            } catch (RuntimeException e) {
                log.warn("Drafts for server '{}' couldn't be asked to update after its mark changed ({}); they update "
                        + "with its next change", owner, e.getClass().getSimpleName());
            }
        }
    }

    // ── Taking a mark away ──────────────────────────────────────────────────────────────────────────────────────

    /** One admin takes a mark away, at once: it tightens what the gateway lets through. A reason is optional. */
    public Review remove(String tenant, UUID id, String reason, String actor, String actorSub, Instant now) {
        String why = reason == null || reason.isBlank() ? null : reason.strip();
        if (why != null && (why.codePointCount(0, why.length()) > SetupReviewService.REASON_MAX
                || why.codePoints().anyMatch(ch -> Character.isISOControl(ch) && ch != '\n' && ch != '\r'
                && ch != '\t'))) {
            return Review.refused(Status.BAD_REQUEST, BAD_REMOVE_REASON);
        }
        Review out = inTx(() -> {
            IntentTrustMarkEntity m = id == null ? null : marks.lockById(id, tenant).orElse(null);
            if (m == null) {
                return Review.refused(Status.NOT_FOUND, NO_SUCH_MARK);
            }
            if (!IntentTrustMarkEntity.ACTIVE.equals(m.getStatus())) {
                return Review.refused(Status.CONFLICT, NOT_ACTIVE);
            }
            m.setStatus(IntentTrustMarkEntity.REMOVED);
            m.setActiveSlot(null);
            m.setRemovedBy(actor);
            m.setRemovedBySub(actorSub);
            m.setRemovedAt(utc(now));
            m.setRemovedReason(why);
            marks.saveAndFlush(m);
            log.info("An admin took away the mark on {} '{}'", whatOf(m.getKind()), m.getOwnerName());
            return Review.done(Map.of("mark", markView(m)));
        });
        if (out.status() == Status.DONE) {
            @SuppressWarnings("unchecked")
            Map<String, Object> m = (Map<String, Object>) out.body().get("mark");
            changed(tenant, kindOf((String) m.get("kind")), (String) m.get("protocol"), (String) m.get("owner"));
        }
        return out;
    }

    // ── The development setup ───────────────────────────────────────────────────────────────────────────────────

    /**
     * Marks an agent as acting only through the gateway for the automatic development setup, at the address it has
     * now, unless it was ever marked at that address (one a person took away stays taken away). True when it marked it.
     */
    boolean seed(String tenant, String kind, String protocol, String owner, String endpointS256, String actor,
                 String reason, Instant now) {
        if (endpointS256 == null) {
            return false;
        }
        try {
            return Boolean.TRUE.equals(inTx(() -> {
                for (IntentTrustMarkEntity m : marks.findByWsTenantNameAndKindAndProtocolAndOwnerNameOrderBySetAtDesc(
                        tenant, kind, protocol, owner)) {
                    if (endpointS256.equals(m.getEndpointS256())) {
                        return false; // marked here before: by this setup or a person, and maybe taken away since
                    }
                }
                LocalDateTime at = utc(now);
                marks.lockActive(tenant, kind, protocol, owner).ifPresent(old -> {
                    old.setStatus(IntentTrustMarkEntity.REMOVED);
                    old.setActiveSlot(null);
                    old.setRemovedBy(actor);
                    old.setRemovedAt(at);
                    old.setRemovedReason(SET_AGAIN);
                    marks.saveAndFlush(old);
                });
                marks.saveAndFlush(IntentTrustMarkEntity.builder()
                        .id(UUID.randomUUID())
                        .wsTenantName(tenant)
                        .kind(kind)
                        .protocol(protocol)
                        .ownerName(owner)
                        .endpointS256(endpointS256)
                        .status(IntentTrustMarkEntity.ACTIVE)
                        .activeSlot(1)
                        .reason(reason)
                        .requestedBy(actor)
                        .approvedBy(actor)
                        .setAt(at)
                        .build());
                return true;
            }));
        } catch (DataIntegrityViolationException e) {
            return false; // another gateway copy marked it first
        } finally {
            forget(tenant);
        }
    }

    // ── The list ────────────────────────────────────────────────────────────────────────────────────────────────

    /**
     * The tenant's agents and servers with their mark: set and applying, set for an address it no longer has, waiting
     * for a second admin, or none; and the last few marks each had.
     */
    public Review list(String tenant, String actorSub, Instant now) {
        Map<String, String> agents = new TreeMap<>();
        Map<String, String> servers = new TreeMap<>();
        for (Object[] r : snapshots.ownerAddresses(tenant)) {
            String protocol = (String) r[0];
            String owner = (String) r[1];
            if (A2A.equals(protocol)) {
                agents.putIfAbsent(owner, protocol);
            } else if (MCP.equals(protocol)) {
                servers.putIfAbsent(owner, protocol);
            }
        }
        List<IntentTrustMarkEntity> all = marks.findByWsTenantNameOrderBySetAtDesc(tenant);
        LocalDateTime at = utc(now);
        List<IntentPendingChangeEntity> waiting = new ArrayList<>();
        for (IntentPendingChangeEntity c : changes.findByWsTenantNameAndStatusOrderByRequestedAtDesc(tenant,
                IntentPendingChangeEntity.WAITING, PageRequest.of(0, SetupReviewService.MAX_CHANGES))) {
            if (isMark(c) && c.getExpiresAt().isAfter(at)) {
                waiting.add(c); // one past its time is marked expired when the inbox is read
            }
        }
        List<Map<String, Object>> agentRows = new ArrayList<>();
        for (String a : agents.keySet()) {
            Map<String, Object> row = row(tenant, IntentTrustMarkEntity.GATEWAY_ONLY, A2A, a, all, waiting, actorSub);
            row.put("handsOver", handsOver(tenant, a));
            agentRows.add(row);
        }
        List<Map<String, Object>> serverRows = new ArrayList<>();
        for (String s : servers.keySet()) {
            serverRows.add(row(tenant, IntentTrustMarkEntity.TRUSTED_SERVER, MCP, s, all, waiting, actorSub));
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("agents", agentRows);
        body.put("servers", serverRows);
        body.put("waitDays", IntentPendingChangeEntity.WAIT_DAYS);
        return Review.done(body);
    }

    /** Whether the agent has a gateway profile, so work is handed to it; false when that can't be read. */
    private boolean handsOver(String tenant, String agent) {
        try {
            return owners != null && owners.handsOver(tenant, agent);
        } catch (RuntimeException e) {
            return false;
        }
    }

    private Map<String, Object> row(String tenant, String kind, String protocol, String owner,
                                    List<IntentTrustMarkEntity> all, List<IntentPendingChangeEntity> waiting,
                                    String actorSub) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("owner", owner);
        m.put("protocol", protocol);
        m.put("kind", wordOf(kind));
        String address = catalog.addressOf(tenant, protocol, owner);
        m.put("addressKnown", address != null);
        List<IntentTrustMarkEntity> mine = all.stream().filter(x -> kind.equals(x.getKind())
                && protocol.equals(x.getProtocol()) && owner.equals(x.getOwnerName())).toList();
        IntentTrustMarkEntity active = mine.stream().filter(x -> IntentTrustMarkEntity.ACTIVE.equals(x.getStatus()))
                .findFirst().orElse(null);
        UUID subject = subjectOf(kind, protocol, owner);
        IntentPendingChangeEntity w = waiting.stream().filter(c -> subject.equals(c.getSubjectId())).findFirst()
                .orElse(null);
        String state;
        if (active != null && address != null && address.equals(active.getEndpointS256())) {
            state = "marked";
        } else if (w != null) {
            state = "waiting";
        } else if (active != null) {
            state = "marked-elsewhere";
        } else {
            state = "not-marked";
        }
        m.put("state", state);
        m.put("mark", active == null ? null : markView(active));
        if (w != null) {
            Map<String, Object> wv = new LinkedHashMap<>();
            wv.put("changeId", w.getId().toString());
            wv.put("requestedBy", w.getRequestedBy());
            wv.put("requestedAt", w.getRequestedAt().toString() + "Z");
            wv.put("expiresAt", w.getExpiresAt().toString() + "Z");
            wv.put("reason", w.getReason());
            wv.put("mine", w.getRequestedBySub().equals(actorSub));
            m.put("waiting", wv);
        } else {
            m.put("waiting", null);
        }
        List<Map<String, Object>> history = new ArrayList<>();
        for (IntentTrustMarkEntity x : mine) {
            if (x != active && history.size() < HISTORY) {
                history.add(markView(x));
            }
        }
        m.put("history", history);
        return m;
    }

    static Map<String, Object> markView(IntentTrustMarkEntity m) {
        Map<String, Object> v = new LinkedHashMap<>();
        v.put("id", m.getId().toString());
        v.put("kind", wordOf(m.getKind()));
        v.put("protocol", m.getProtocol());
        v.put("owner", m.getOwnerName());
        v.put("status", m.getStatus().toLowerCase(Locale.ROOT));
        v.put("reason", m.getReason());
        v.put("requestedBy", m.getRequestedBy());
        v.put("approvedBy", m.getApprovedBy());
        v.put("note", m.getApprovalNote());
        v.put("setAt", m.getSetAt().toString() + "Z");
        v.put("byDevelopmentSetup", m.getChangeId() == null);
        v.put("removedBy", m.getRemovedBy());
        v.put("removedAt", m.getRemovedAt() == null ? null : m.getRemovedAt().toString() + "Z");
        v.put("removedReason", m.getRemovedReason());
        return v;
    }

    // ── Helpers ─────────────────────────────────────────────────────────────────────────────────────────────────

    private static LocalDateTime utc(Instant now) {
        return LocalDateTime.ofInstant(now, ZoneOffset.UTC);
    }

    private static String json(Object value) {
        try {
            return JSON.writeValueAsString(value);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("A mark change can't be written", e);
        }
    }

    private <T> T inTx(Supplier<T> work) {
        return tx == null ? work.get() : tx.execute(status -> work.get());
    }
}
