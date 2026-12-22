package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.capabilityRegistry.model.CapabilityDescriptor;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.model.UriTemplates;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.service.CapabilityRegistryService;
import com.ws.wsAgenticSecurityGateway.intent.model.LabelRead;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredLabel;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolLabel;
import com.ws.wsAgenticSecurityGateway.intent.setup.LabelStore;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import com.ws.wsAgenticSecurityGateway.orchestration.model.Hop;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.Set;

/**
 * The labels the intent checks read (engine M3): what each tool and skill does, and which of its inputs name its
 * target, side, quantity or recipient, from the tenant's own approved labels in the label store. A tool or skill with
 * no approved label of the tenant's gets no answer here, and the checks treat it as not reviewed: they ask a person
 * or refuse rather than guess. Prompts, resources and address templates are labelled the same way (build order step
 * 85): a prompt by its name, a plain resource by its address, and a read through a template by the template.
 *
 * <p><b>Lookup.</b> By the tenant and the registration key (the server or agent, and the tool's own name there), or by
 * the published name the gateway gives it, exact and case-sensitive. One tenant's label never answers for another
 * tenant.
 *
 * <p><b>One label per step.</b> A step reads its label once ({@link #forHop}); every later check of the same step gets
 * the same one, so a label approved while a step runs never changes that step halfway, and the next step reads the
 * approved one. A step read before the gateway has matched it to its server is read by the registration its name has
 * in the registry at that moment; a label for any other registration never applies to the step once it is matched (the
 * step then counts as not reviewed, the stricter answer).
 *
 * <p><b>Where the step goes (build order step 35).</b> A label applies only where its server or agent was reviewed:
 * its address must be the one the server is reached at now (its live session, or the address the gateway sends the
 * agent's messages to). A server repointed elsewhere goes back to review, and a same-named server at another address
 * inherits nothing. A tool server with no live session can't be sent anything, so where it was last kept answers
 * instead, and its steps are decided as before and then refused as not connected.
 */
@Slf4j
@Component
public class ToolLabelCatalog {

    private final LabelStore store;
    private final CapabilityRegistryService registry;
    private final ServerAddresses addresses;

    /** A reader with no live sessions to ask: every server and agent counts as being where it was last kept. */
    public ToolLabelCatalog(LabelStore store, CapabilityRegistryService registry) {
        this(store, registry, null);
    }

    @Autowired
    public ToolLabelCatalog(LabelStore store, CapabilityRegistryService registry, ServerAddresses addresses) {
        this.store = store;
        this.registry = registry;
        this.addresses = addresses;
    }

    /**
     * The label this step is decided with, read the first time it is asked for and kept on the step. Empty for a
     * tool, skill, prompt or resource with no approved label of the tenant's, and when the labels can't be read (the
     * step then counts as not reviewed, the stricter answer). Never throws.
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

    /**
     * When no label decides this step because its tool or skill changed beyond wording since its label was approved
     * (build order step 41): that label, which decides nothing, read with the step's label and kept with it. Empty
     * otherwise, and when the labels can't be read. Never throws.
     */
    public Optional<StoredLabel> changedForHop(Hop hop, String tenant) {
        if (hop == null || forHop(hop, tenant).isPresent()) {
            return Optional.empty();
        }
        LabelRead read = hop.labelRead();
        if (read == null || read.changed() == null) {
            return Optional.empty();
        }
        StoredLabel changed = read.changed();
        if (hop.serverName() != null && hop.originalName() != null
                && !(hop.serverName().equals(changed.owner()) && hop.originalName().equals(changed.key()))) {
            return Optional.empty(); // read for another registration: says nothing about this one
        }
        return Optional.of(changed);
    }

    /**
     * The tenant's label of the tool or skill with this registration key that decides nothing because the tool changed
     * beyond wording since it was approved (build order step 41), bound where its server or agent is now. Empty when
     * there is none, when an approved label applies, or when the labels can't be read.
     */
    public Optional<StoredLabel> changedByKey(String tenant, CapabilityType type, String owner, String key) {
        try {
            LabelStore.TenantLabels labels = store.deciding(tenant);
            if (applying(labels, tenant, labels.byKey(type, owner, key)).isPresent()) {
                return Optional.empty();
            }
            return applying(labels, tenant, labels.changedByKey(type, owner, key));
        } catch (RuntimeException e) {
            log.warn("Labels of tenant '{}' couldn't be read ({})", tenant, e.getClass().getSimpleName());
            return Optional.empty();
        }
    }

    /** {@link #forHop} as the role label the checks read. */
    public Optional<ToolLabel> labelForHop(Hop hop, String tenant) {
        return forHop(hop, tenant).map(StoredLabel::label);
    }

    /**
     * Build order step 98: the label in force for a tool, by its server and the name its server gives it, as a step of
     * the tool would read it now; empty for none, or when the labels can't be read.
     */
    public Optional<ToolLabel> inForce(String tenant, String owner, String key) {
        if (tenant == null || owner == null || key == null) {
            return Optional.empty();
        }
        try {
            LabelStore.TenantLabels labels = store.deciding(tenant);
            return applying(labels, tenant, labels.byKey(CapabilityType.TOOL, owner, key)).map(StoredLabel::label);
        } catch (RuntimeException e) {
            log.warn("Labels of tenant '{}' couldn't be read ({}); '{}' counts as not reviewed", tenant,
                    e.getClass().getSimpleName(), key);
            return Optional.empty();
        }
    }

    private LabelRead read(Hop hop, String tenant) {
        CapabilityType type = labelType(hop.capabilityType(), hop.originalName());
        if (type == null) {
            return LabelRead.NONE;
        }
        String t = hop.stepMode() != null && hop.stepMode().tenant() != null ? hop.stepMode().tenant() : tenant;
        try {
            LabelStore.TenantLabels labels = store.deciding(t);
            String owner = hop.serverName();
            String key = hop.originalName();
            if ((owner == null || key == null) && registry != null && hop.publicName() != null) {
                // Not matched to its server yet: the registration the registry gives the name now (a resource's is
                // its address, or its template).
                Optional<CapabilityDescriptor> d = registry.lookupByPublicName(hop.publicName());
                String registered = d.map(c -> registeredKey(hop.capabilityType(), c)).orElse(null);
                if (d.isPresent() && d.get().getServerConfigName() != null && registered != null) {
                    owner = d.get().getServerConfigName();
                    key = registered;
                    type = labelType(hop.capabilityType(), registered);
                }
            }
            if (owner != null && key != null) {
                StoredLabel deciding = applying(labels, t, labels.byKey(type, owner, key)).orElse(null);
                return new LabelRead(deciding, deciding != null ? null
                        : applying(labels, t, labels.changedByKey(type, owner, key)).orElse(null));
            }
            if (labels.sharedName(type, hop.publicName())) {
                return null;
            }
            StoredLabel deciding = applying(labels, t, labels.byName(type, hop.publicName())).orElse(null);
            return new LabelRead(deciding, deciding != null ? null
                    : applying(labels, t, labels.changedByName(type, hop.publicName())).orElse(null));
        } catch (RuntimeException e) {
            log.warn("Labels of tenant '{}' couldn't be read ({}); '{}' counts as not reviewed for this step", t,
                    e.getClass().getSimpleName(), hop.publicName());
            return LabelRead.NONE;
        }
    }

    /**
     * The kind of label a step of this kind is decided by (build order step 85): its own kind, but a resource read
     * through an address template by the template's label. Null for a kind that has no labels.
     *
     * @param key the step's registration key: a resource's is its address, or the template it was read through
     */
    public static CapabilityType labelType(CapabilityType type, String key) {
        if (type == null) {
            return null;
        }
        return switch (type) {
            case TOOL, SKILL, PROMPT -> type;
            case RESOURCE -> UriTemplates.isTemplate(key) ? CapabilityType.RESOURCE_TEMPLATE : CapabilityType.RESOURCE;
            case RESOURCE_TEMPLATE -> null;
        };
    }

    /**
     * The registration key a step's label is kept under, as the registry has it: a tool's, skill's or prompt's own
     * name, and a resource's address or the template it was published with (build order step 85).
     */
    public static String registeredKey(CapabilityType type, CapabilityDescriptor d) {
        if (type == null || d == null) {
            return null;
        }
        return type == CapabilityType.RESOURCE || type == CapabilityType.RESOURCE_TEMPLATE ? d.getResourceUri()
                : d.getOriginalName();
    }

    /**
     * The tenant's approved label of the tool or skill with this registration key: the server or agent it belongs to
     * and its own name there. Empty when none applies or the labels can't be read.
     */
    public Optional<StoredLabel> findByKey(String tenant, CapabilityType type, String owner, String key) {
        try {
            LabelStore.TenantLabels labels = store.deciding(tenant);
            return applying(labels, tenant, labels.byKey(type, owner, key));
        } catch (RuntimeException e) {
            log.warn("Labels of tenant '{}' couldn't be read ({})", tenant, e.getClass().getSimpleName());
            return Optional.empty();
        }
    }

    /**
     * The label that applies now to the tool or skill a held step called (build order step 35): by registration key
     * when the step knew its server or agent, else by published name, and only where its server or agent is now.
     * Unlike the other reads here it throws when the labels can't be read, so a caller can tell "none applies" from
     * "can't tell".
     */
    public Optional<StoredLabel> applyingNow(String tenant, CapabilityType type, String owner, String key,
                                             String publicName) {
        LabelStore.TenantLabels labels = store.deciding(tenant);
        if (owner != null && key != null) {
            return applying(labels, tenant, labels.byKey(type, owner, key));
        }
        if (labels.sharedName(type, publicName)) {
            return Optional.empty();
        }
        return applying(labels, tenant, labels.byName(type, publicName));
    }

    /**
     * The tenant's approved label of the tool or skill published under this name, exact and case-sensitive. Empty when
     * none applies, when two of the tenant's labels share the name, or when the labels can't be read.
     */
    public Optional<StoredLabel> find(String tenant, CapabilityType type, String publicName) {
        try {
            LabelStore.TenantLabels labels = store.deciding(tenant);
            return applying(labels, tenant, labels.byName(type, publicName));
        } catch (RuntimeException e) {
            log.warn("Labels of tenant '{}' couldn't be read ({})", tenant, e.getClass().getSimpleName());
            return Optional.empty();
        }
    }

    /** Every approved label of the tenant that applies where its server or agent is now; empty when they can't be read. */
    public Collection<StoredLabel> deciding(String tenant) {
        try {
            LabelStore.TenantLabels labels = store.deciding(tenant);
            List<StoredLabel> out = new ArrayList<>();
            for (StoredLabel s : labels.all()) {
                if (s.boundTo(addressOf(labels, tenant, s.protocol(), s.owner()))) {
                    out.add(s);
                }
            }
            return out;
        } catch (RuntimeException e) {
            log.warn("Labels of tenant '{}' couldn't be read ({})", tenant, e.getClass().getSimpleName());
            return List.of();
        }
    }

    /**
     * Where the server or agent is reached now, as an address fingerprint: its live address, or, when it isn't reached,
     * where it was last kept. Null when that can't be told, and then no label applies.
     */
    public String addressOf(LabelStore.TenantLabels labels, String tenant, String protocol, String owner) {
        ServerAddresses.Live live = addresses == null ? ServerAddresses.Live.NOT_REACHED
                : addresses.live(tenant, protocol, owner);
        if (live.reached()) {
            return live.address();
        }
        return labels == null ? null : labels.keptAddress(protocol, owner).orElse(null);
    }

    /** Where the tenant's server or agent is reached now, as the other {@code addressOf} tells it. */
    public String addressOf(String tenant, String protocol, String owner) {
        try {
            return addressOf(store.deciding(tenant), tenant, protocol, owner);
        } catch (RuntimeException e) {
            log.warn("Labels of tenant '{}' couldn't be read ({})", tenant, e.getClass().getSimpleName());
            return addressOf(null, tenant, protocol, owner);
        }
    }

    /** The one label of these (one registration, one per address) that was reviewed where its server is now. */
    private Optional<StoredLabel> applying(LabelStore.TenantLabels labels, String tenant,
                                           List<StoredLabel> candidates) {
        if (candidates.isEmpty()) {
            return Optional.empty();
        }
        StoredLabel first = candidates.get(0);
        String address = addressOf(labels, tenant, first.protocol(), first.owner());
        for (StoredLabel s : candidates) {
            if (s.boundTo(address)) {
                return Optional.of(s);
            }
        }
        return Optional.empty();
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
