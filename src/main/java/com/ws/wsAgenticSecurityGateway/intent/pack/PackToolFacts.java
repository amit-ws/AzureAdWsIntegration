package com.ws.wsAgenticSecurityGateway.intent.pack;

import com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin.Pins;
import com.ws.wsAgenticSecurityGateway.intent.setup.IntentCapabilityDefinitionRepository;
import com.ws.wsAgenticSecurityGateway.intent.setup.LabelDraft;
import com.ws.wsAgenticSecurityGateway.intent.setup.LabelDrafter;
import com.ws.wsAgenticSecurityGateway.intent.setup.Lexicon;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

import java.time.Instant;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * What the tools a config pack relies on declare (build order step 46), for the pack validator: whether a tool moves
 * money, and whether one of its inputs is an amount. Read by the gateway's own label drafter (deterministic: the same
 * declaration always reads the same) from what the tool declared at the version the pack names. A version's
 * declaration never changes, so what is read is kept. A version the gateway never kept, or can't read now, is unknown,
 * and the validator reads unknown the strictest way; it is looked up again after a minute.
 */
@Slf4j
@Component
public class PackToolFacts {

    /** The most versions kept, so the memory used stays small. */
    static final int MAX_KEPT = 4_096;
    /** How long an unknown version is unknown before it is looked up again. */
    static final long RETRY_NANOS = 60_000_000_000L;

    /** What one version of a tool declares: whether it moves money (null when unknown), and an amount input. */
    public record Declared(Boolean money, boolean amount) {

        public static final Declared UNKNOWN = new Declared(null, false);
        /** For tests: a tool known to move no money. */
        public static final Declared NO_MONEY = new Declared(false, false);
    }

    private final IntentCapabilityDefinitionRepository definitions;
    private final LabelDrafter drafter;
    private final Map<String, Declared> kept = Collections.synchronizedMap(new LinkedHashMap<>(64, 0.75f, true) {
        @Override
        protected boolean removeEldestEntry(Map.Entry<String, Declared> eldest) {
            return size() > MAX_KEPT;
        }
    });
    private final Map<String, Long> unknownSince = Collections.synchronizedMap(new LinkedHashMap<>(64, 0.75f, true) {
        @Override
        protected boolean removeEldestEntry(Map.Entry<String, Long> eldest) {
            return size() > MAX_KEPT;
        }
    });
    private volatile Instant lastWarn = Instant.EPOCH;

    @Autowired
    public PackToolFacts(IntentCapabilityDefinitionRepository definitions) {
        this(definitions, new LabelDrafter(Lexicon.english(), List.of()));
    }

    PackToolFacts(IntentCapabilityDefinitionRepository definitions, LabelDrafter drafter) {
        this.definitions = definitions;
        this.drafter = drafter;
    }

    /** What the version of a tool that this need names declares, in a tenant. Never throws. */
    public Declared of(String tenant, PackFile.Need n) {
        if (tenant == null || n == null) {
            return Declared.UNKNOWN;
        }
        String key = tenant + '\u0000' + n.protocol() + '\u0000' + n.owner() + '\u0000' + n.key() + '\u0000'
                + n.pinFormat() + '\u0000' + n.pin();
        Declared known = kept.get(key);
        if (known != null) {
            return known;
        }
        long now = System.nanoTime();
        Long since = unknownSince.get(key);
        if (since != null && now - since < RETRY_NANOS) {
            return Declared.UNKNOWN;
        }
        try {
            CapabilityType type = PackStore.typeOf(n.protocol());
            String text = definitions.definitionsAt(tenant, n.protocol(), n.owner(), type.name(), Pins.s256(n.key()),
                    n.pin()).stream().filter(Objects::nonNull).findFirst().orElse(null);
            if (text == null) {
                unknownSince.put(key, now);
                return Declared.UNKNOWN;
            }
            LabelDraft draft = drafter.draft(new LabelDrafter.Declared(n.protocol(), n.owner(), type, n.key(),
                    n.pinFormat(), n.pin(), text));
            boolean money = draft.flags() != null && draft.flags().contains(Lexicon.Flag.MONEY);
            boolean amount = draft.roles() != null && draft.roles().stream()
                    .anyMatch(r -> r.role() == LabelDraft.Role.AMOUNT);
            Declared out = new Declared(money, amount);
            kept.put(key, out);
            unknownSince.remove(key);
            return out;
        } catch (RuntimeException e) {
            unknownSince.put(key, now);
            Instant at = Instant.now();
            if (at.isAfter(lastWarn.plusSeconds(60))) {
                lastWarn = at;
                log.warn("What a tool a config pack relies on declares couldn't be read ({}); it counts as moving "
                        + "money until it can be read", e.getClass().getSimpleName());
            }
            return Declared.UNKNOWN;
        }
    }
}
