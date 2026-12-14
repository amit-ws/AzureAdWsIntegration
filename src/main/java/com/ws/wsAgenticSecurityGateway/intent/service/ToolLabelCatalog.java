package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.capabilityRegistry.model.CapabilityDescriptor;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.service.CapabilityRegistryService;
import com.ws.wsAgenticSecurityGateway.intent.model.LabelRead;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredLabel;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolLabel;
import com.ws.wsAgenticSecurityGateway.intent.setup.LabelStore;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import com.ws.wsAgenticSecurityGateway.orchestration.model.Hop;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.Set;

/**
 * The labels the intent checks read (engine M3): what each tool and skill does, and which of its inputs name its
 * target, side, quantity or recipient, from the tenant's own approved labels in the label store. A tool or skill with
 * no approved label of the tenant's gets no answer here, and the checks treat it as not reviewed: they ask a person
 * or refuse rather than guess.
 *
 * <p><b>Lookup.</b> By the tenant and the registration key (the server or agent, and the tool's own name there), or by
 * the published name the gateway gives it, exact and case-sensitive. One tenant's label never answers for another
 * tenant. Prompts and resources are never labelled: callers treat them as reads, not as unlabelled.
 *
 * <p><b>One label per step.</b> A step reads its label once ({@link #forHop}); every later check of the same step gets
 * the same one, so a label approved while a step runs never changes that step halfway, and the next step reads the
 * approved one. A step read before the gateway has matched it to its server is read by the registration its name has
 * in the registry at that moment; a label for any other registration never applies to the step once it is matched (the
 * step then counts as not reviewed, the stricter answer).
 */
@Slf4j
@Component
public class ToolLabelCatalog {

    private final LabelStore store;
    private final CapabilityRegistryService registry;

    public ToolLabelCatalog(LabelStore store, CapabilityRegistryService registry) {
        this.store = store;
        this.registry = registry;
    }

    /**
     * The label this step is decided with, read the first time it is asked for and kept on the step. Empty for a
     * prompt or resource, for a tool or skill with no approved label of the tenant's, and when the labels can't be
     * read (the step then counts as not reviewed, the stricter answer). Never throws.
     *
     * @param tenant the step's tenant; the step's own stamp is used when it has one
     */
    public Optional<StoredLabel> forHop(Hop hop, String tenant) {
        if (hop == null) {
            return Optional.empty();
        }
        LabelRead read = hop.labelRead();
        if (read == null) {
            LabelRead fresh = read(hop, tenant);
            if (fresh == null) {
                return Optional.empty(); // a name two labels share, before the step knows its server: not kept
            }
            read = hop.keepLabelRead(fresh);
        }
        StoredLabel label = read.label();
        if (label != null && hop.serverName() != null && hop.originalName() != null
                && !(hop.serverName().equals(label.owner()) && hop.originalName().equals(label.key()))) {
            // Read for one registration, run against another (the registry changed in between): never apply it.
            log.warn("The label read for '{}' belongs to '{}' / '{}', but the step runs on '{}' / '{}'; the step "
                    + "counts as not reviewed", hop.publicName(), label.owner(), label.key(), hop.serverName(),
                    hop.originalName());
            return Optional.empty();
        }
        return Optional.ofNullable(label);
    }

    /** {@link #forHop} as the role label the checks read. */
    public Optional<ToolLabel> labelForHop(Hop hop, String tenant) {
        return forHop(hop, tenant).map(StoredLabel::label);
    }

    private LabelRead read(Hop hop, String tenant) {
        CapabilityType type = hop.capabilityType();
        if (type != CapabilityType.TOOL && type != CapabilityType.SKILL) {
            return LabelRead.NONE;
        }
        String t = hop.stepMode() != null && hop.stepMode().tenant() != null ? hop.stepMode().tenant() : tenant;
        try {
            LabelStore.TenantLabels labels = store.deciding(t);
            String owner = hop.serverName();
            String key = hop.originalName();
            if ((owner == null || key == null) && registry != null && hop.publicName() != null) {
                // Not matched to its server yet: the registration the registry gives the name now.
                Optional<CapabilityDescriptor> d = registry.lookupByPublicName(hop.publicName());
                if (d.isPresent() && d.get().getServerConfigName() != null && d.get().getOriginalName() != null) {
                    owner = d.get().getServerConfigName();
                    key = d.get().getOriginalName();
                }
            }
            if (owner != null && key != null) {
                return new LabelRead(labels.byKey(type, owner, key).orElse(null));
            }
            if (labels.sharedName(type, hop.publicName())) {
                return null;
            }
            return new LabelRead(labels.byName(type, hop.publicName()).orElse(null));
        } catch (RuntimeException e) {
            log.warn("Labels of tenant '{}' couldn't be read ({}); '{}' counts as not reviewed for this step", t,
                    e.getClass().getSimpleName(), hop.publicName());
            return LabelRead.NONE;
        }
    }

    /**
     * The tenant's approved label of the tool or skill with this registration key: the server or agent it belongs to
     * and its own name there. Empty when none applies or the labels can't be read.
     */
    public Optional<StoredLabel> findByKey(String tenant, CapabilityType type, String owner, String key) {
        try {
            return store.deciding(tenant).byKey(type, owner, key);
        } catch (RuntimeException e) {
            log.warn("Labels of tenant '{}' couldn't be read ({})", tenant, e.getClass().getSimpleName());
            return Optional.empty();
        }
    }

    /**
     * The tenant's approved label of the tool or skill published under this name, exact and case-sensitive. Empty when
     * none applies, when two of the tenant's labels share the name, or when the labels can't be read.
     */
    public Optional<StoredLabel> find(String tenant, CapabilityType type, String publicName) {
        try {
            return store.deciding(tenant).byName(type, publicName);
        } catch (RuntimeException e) {
            log.warn("Labels of tenant '{}' couldn't be read ({})", tenant, e.getClass().getSimpleName());
            return Optional.empty();
        }
    }

    /** Every approved label of the tenant; empty when they can't be read. */
    public Collection<StoredLabel> deciding(String tenant) {
        try {
            return store.deciding(tenant).all();
        } catch (RuntimeException e) {
            log.warn("Labels of tenant '{}' couldn't be read ({})", tenant, e.getClass().getSimpleName());
            return List.of();
        }
    }

    /**
     * Whether a label still fits the tool as registered (M1): every input it names is one the tool's input schema
     * declares. A label that names no input always fits; a schema that can't be read fits no label that names one.
     * A label that doesn't fit counts as no review at all.
     */
    public static boolean matchesSchema(ToolLabel label, String inputSchema) {
        if (label == null) {
            return false;
        }
        List<String> needed = label.labelledArguments();
        if (needed.isEmpty()) {
            return true;
        }
        Set<String> inputs = IntentFactsService.schemaInputNames(inputSchema);
        return inputs != null && inputs.containsAll(needed);
    }
}
