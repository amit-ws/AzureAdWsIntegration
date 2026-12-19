package com.ws.wsAgenticSecurityGateway.pdp.service;

import com.ws.wsAgenticSecurityGateway.agentRegistry.entity.GatewayAgentEntity;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentRegistryService;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.common.context.TenantContext;
import com.ws.wsAgenticSecurityGateway.pdp.entity.GatewayCustomAttributeEntity;
import com.ws.wsAgenticSecurityGateway.pdp.entity.GatewayPolicyEntity;
import com.ws.wsAgenticSecurityGateway.pdp.repository.GatewayCustomAttributeRepository;
import com.ws.wsAgenticSecurityGateway.pdp.repository.GatewayPolicyRepository;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;

@Service
@Slf4j
public class CustomAttributeService {

    private static final long CACHE_TTL_MS = 30_000;
    private static final Pattern VALID_ATTR_NAME = Pattern.compile("^[a-zA-Z][a-zA-Z0-9_]*$");
    private static final Set<String> VALID_DATA_TYPES = Set.of("STRING", "INTEGER", "BOOLEAN");
    private static final Set<String> VALID_VALUE_SOURCES = Set.of("STATIC", "HEADER", "AGENT_FIELD");
    private static final Set<String> VALID_AGENT_FIELDS = Set.of(
            "totalRequests", "totalSessions", "status", "approvalStatus",
            "protocolVersion", "firstSeenAt", "lastSeenAt", "agentVersion"
    );

    /** C1: a name the gateway uses for its own value, or the intent prefix. */
    static final String RESERVED = "This name is used by the gateway for its own value, so it can't be a custom "
            + "attribute. Choose another name.";

    private final GatewayCustomAttributeRepository repository;
    private final AgentRegistryService agentRegistryService;
    private final GatewayAuditService auditService;
    private final GatewayPolicyRepository policyRepository;

    /** One cache per tenant, so a tenant's custom values never reach another tenant's steps. */
    private record Cached(List<GatewayCustomAttributeEntity> rows, long at) {
    }

    private final Map<String, Cached> cache = new ConcurrentHashMap<>();

    /** Reserved rows already logged (L2), so each is logged once. */
    private final Set<UUID> reservedLogged = ConcurrentHashMap.newKeySet();

    public CustomAttributeService(GatewayCustomAttributeRepository repository,
                                   AgentRegistryService agentRegistryService,
                                   GatewayAuditService auditService,
                                   GatewayPolicyRepository policyRepository) {
        this.repository = repository;
        this.agentRegistryService = agentRegistryService;
        this.auditService = auditService;
        this.policyRepository = policyRepository;
    }

    /** What a delete or a switch did: done, not found (here, for this tenant), or refused while policies use it. */
    public enum Outcome { DONE, NOT_FOUND, IN_USE }

    public record Change(Outcome outcome, GatewayCustomAttributeEntity attribute, String error) {
        static Change done(GatewayCustomAttributeEntity attribute) {
            return new Change(Outcome.DONE, attribute, null);
        }

        static Change notFound() {
            return new Change(Outcome.NOT_FOUND, null, null);
        }

        static Change inUse(String error) {
            return new Change(Outcome.IN_USE, null, error);
        }
    }

    public List<GatewayCustomAttributeEntity> getAll() {
        return repository.findAllByWsTenantName(TenantContext.get());
    }

    /** The caller's tenant's attribute; another tenant's id is not found. */
    public Optional<GatewayCustomAttributeEntity> getById(UUID id) {
        return repository.findByIdAndWsTenantName(id, TenantContext.get());
    }

    /** The caller's tenant's switched-on attributes, without any that use a reserved name. */
    public List<GatewayCustomAttributeEntity> getEnabledAttributes() {
        return enabledFor(TenantContext.get()).stream().filter(a -> !isReserved(a.getAttributeName())).toList();
    }

    @Transactional
    public AttributeResult create(GatewayCustomAttributeEntity attr) {
        String error = validate(attr, false);
        if (error != null) {
            return AttributeResult.error(error);
        }

        attr.setId(null); // a new row: an id in the body never picks the row to write
        attr.setDataType(attr.getDataType().toUpperCase());
        attr.setValueSource(attr.getValueSource().toUpperCase());
        if (attr.getEnabled() == null) {
            attr.setEnabled(true);
        }
        attr.setWsTenantName(TenantContext.get());

        GatewayCustomAttributeEntity saved = repository.save(attr);
        invalidateCache();
        log.info("Created custom attribute: {} (source={}, type={})",
                saved.getAttributeName(), saved.getValueSource(), saved.getDataType());
        auditService.auditPdpCustomAttrCreated(saved.getAttributeName(),
                saved.getValueSource(), saved.getDataType());
        return AttributeResult.success(saved);
    }

    @Transactional
    public AttributeResult update(UUID id, GatewayCustomAttributeEntity updates) {
        Optional<GatewayCustomAttributeEntity> existing = repository.findByIdAndWsTenantName(id, TenantContext.get());
        if (existing.isEmpty()) {
            return AttributeResult.error("Attribute not found: " + id);
        }

        GatewayCustomAttributeEntity attr = existing.get();

        if (updates.getDisplayName() != null) attr.setDisplayName(updates.getDisplayName());
        if (updates.getDescription() != null) attr.setDescription(updates.getDescription());
        if (updates.getDefaultValue() != null) attr.setDefaultValue(updates.getDefaultValue());

        if (updates.getDataType() != null) {
            String dt = updates.getDataType().toUpperCase();
            if (!VALID_DATA_TYPES.contains(dt)) {
                return AttributeResult.error("Invalid dataType: " + dt + ". Must be one of: " + VALID_DATA_TYPES);
            }
            // C4 (build order step 21): a stored policy that names the attribute was written for its type, so a new
            // type would leave that policy comparing the wrong kind of value (a number against text, say). The type
            // stays while any stored policy of the tenant names it. A reserved name never applied, so it may change.
            if (!dt.equals(attr.getDataType()) && !isReserved(attr.getAttributeName())) {
                List<String> users = policiesNaming(TenantContext.get(), attr.getAttributeName(), false);
                if (!users.isEmpty()) {
                    return AttributeResult.error(users.size() == 1
                            ? "Policy \"" + users.get(0) + "\" uses this attribute, so its type can't change. Change "
                                    + "or delete that policy first."
                            : "Policy \"" + users.get(0) + "\" and " + (users.size() - 1) + " more use this attribute, "
                                    + "so its type can't change. Change or delete them first.");
                }
            }
            attr.setDataType(dt);
        }

        if (updates.getValueSource() != null) {
            String vs = updates.getValueSource().toUpperCase();
            if (!VALID_VALUE_SOURCES.contains(vs)) {
                return AttributeResult.error("Invalid valueSource: " + vs + ". Must be one of: " + VALID_VALUE_SOURCES);
            }
            attr.setValueSource(vs);
        }

        if (updates.getSourceKey() != null) {
            attr.setSourceKey(updates.getSourceKey());
        }

        String error = validateSourceKey(attr);
        if (error != null) {
            return AttributeResult.error(error);
        }

        GatewayCustomAttributeEntity saved = repository.save(attr);
        invalidateCache();
        log.info("Updated custom attribute: {}", saved.getAttributeName());
        auditService.auditPdpCustomAttrUpdated(saved.getAttributeName());
        return AttributeResult.success(saved);
    }

    /**
     * Deletes the caller's tenant's attribute, unless a stored policy of the tenant names it (C2): deleting it would
     * leave that policy's condition always false. An attribute with a reserved name never applied, so it can go.
     */
    @Transactional
    public Change delete(UUID id) {
        String tenant = TenantContext.get();
        Optional<GatewayCustomAttributeEntity> existing = repository.findByIdAndWsTenantName(id, tenant);
        if (existing.isEmpty()) {
            return Change.notFound();
        }
        String attrName = existing.get().getAttributeName();
        if (!isReserved(attrName)) {
            List<String> users = policiesNaming(tenant, attrName, false);
            if (!users.isEmpty()) {
                return Change.inUse(users.size() == 1
                        ? "Policy \"" + users.get(0) + "\" uses this attribute. Change or delete that policy first."
                        : "Policy \"" + users.get(0) + "\" and " + (users.size() - 1) + " more use this attribute. "
                                + "Change or delete them first.");
            }
        }
        repository.deleteById(id);
        invalidateCache();
        log.info("Deleted custom attribute: {} ({})", attrName, id);
        auditService.auditPdpCustomAttrDeleted(attrName);
        return Change.done(existing.get());
    }

    /**
     * Switches the caller's tenant's attribute on or off. Switching off is refused while a switched-on policy of the
     * tenant names it (C3), since it would then always count as false there. Switching on always works.
     */
    @Transactional
    public Change toggleEnabled(UUID id) {
        String tenant = TenantContext.get();
        Optional<GatewayCustomAttributeEntity> existing = repository.findByIdAndWsTenantName(id, tenant);
        if (existing.isEmpty()) {
            return Change.notFound();
        }
        GatewayCustomAttributeEntity attr = existing.get();
        boolean on = Boolean.TRUE.equals(attr.getEnabled());
        if (on && !isReserved(attr.getAttributeName())) {
            List<String> users = policiesNaming(tenant, attr.getAttributeName(), true);
            if (!users.isEmpty()) {
                return Change.inUse(users.size() == 1
                        ? "Policy \"" + users.get(0) + "\" uses this attribute and is switched on. Change it or "
                                + "switch it off first."
                        : "Policy \"" + users.get(0) + "\" and " + (users.size() - 1) + " more use this attribute "
                                + "and are switched on. Change them or switch them off first.");
            }
        }
        attr.setEnabled(!on);
        GatewayCustomAttributeEntity saved = repository.save(attr);
        invalidateCache();
        log.info("Toggled custom attribute '{}' to enabled={}", saved.getAttributeName(), saved.getEnabled());
        auditService.auditPdpCustomAttrToggled(saved.getAttributeName(), saved.getEnabled());
        return Change.done(saved);
    }

    /** The tenant's stored policies (switched-on ones only, when asked) that name context.&lt;name&gt;, by name. */
    private List<String> policiesNaming(String tenant, String name, boolean onlyOn) {
        List<GatewayPolicyEntity> rows = onlyOn
                ? policyRepository.findByEnabledTrueAndWsTenantNameOrderByPriorityAsc(tenant)
                : policyRepository.findAllByWsTenantName(tenant);
        return rows.stream()
                .filter(p -> PolicyReadCheck.namesAnyOf(p.getPolicyText(), Set.of(name)))
                .map(GatewayPolicyEntity::getPolicyName)
                .sorted()
                .toList();
    }

    /**
     * The tenant's own attribute names for the save check: the switched-on ones a policy may read, and the
     * switched-off ones it may not name until they are on. Reserved names are left out; they never apply.
     */
    public PolicyReadCheck.Names namesForTenant(String tenant) {
        if (tenant == null || tenant.isBlank()) {
            return PolicyReadCheck.Names.BUILT_IN;
        }
        Set<String> on = new HashSet<>();
        Set<String> off = new HashSet<>();
        for (GatewayCustomAttributeEntity a : repository.findAllByWsTenantName(tenant)) {
            if (a.getAttributeName() == null || isReserved(a.getAttributeName())) {
                continue;
            }
            (Boolean.TRUE.equals(a.getEnabled()) ? on : off).add(a.getAttributeName());
        }
        return new PolicyReadCheck.Names(on, off);
    }

    public Map<String, Object> getStats() {
        String tenant = TenantContext.get();
        Map<String, Object> stats = new LinkedHashMap<>();
        if (tenant != null) {
            stats.put("totalAttributes", repository.findAllByWsTenantName(tenant).size());
            stats.put("enabledAttributes", repository.countByEnabledTrueAndWsTenantName(tenant));
        } else {
            stats.put("totalAttributes", repository.count());
            stats.put("enabledAttributes", repository.countByEnabledTrue());
        }
        return stats;
    }

    /** At startup, names every stored attribute that uses a reserved name: it is ignored (L2). */
    @EventListener(ApplicationReadyEvent.class)
    public void logReservedAtStartup() {
        for (GatewayCustomAttributeEntity attr : repository.findAll()) {
            if (isReserved(attr.getAttributeName())) {
                logReservedOnce(attr);
            }
        }
    }

    /**
     * The step tenant's switched-on custom values for one step. Another tenant's attributes never apply, and a row
     * with a reserved name is skipped (the gateway's own value always wins). No tenant: none.
     */
    public Map<String, Object> resolveAttributes(String tenant,
                                                   Map<String, String> httpHeaders,
                                                   Map<String, Object> transportContext,
                                                   String agentName) {
        List<GatewayCustomAttributeEntity> attrs = enabledFor(tenant);
        if (attrs.isEmpty()) {
            return Collections.emptyMap();
        }

        Map<String, Object> resolved = new LinkedHashMap<>();
        for (GatewayCustomAttributeEntity attr : attrs) {
            if (isReserved(attr.getAttributeName())) {
                logReservedOnce(attr);
                continue;
            }
            try {
                Object value = resolveValue(attr, httpHeaders, transportContext, agentName);
                if (value != null) {
                    resolved.put(attr.getAttributeName(), coerce(value, attr.getDataType()));
                }
            } catch (Exception e) {
                log.debug("Failed to resolve custom attribute '{}': {}",
                        attr.getAttributeName(), e.getMessage());
            }
        }
        return resolved;
    }

    private void logReservedOnce(GatewayCustomAttributeEntity attr) {
        if (attr.getId() == null || reservedLogged.add(attr.getId())) {
            log.warn("Custom attribute '{}' (tenant '{}') uses a name the gateway keeps for its own value, so it is "
                    + "ignored.", attr.getAttributeName(), attr.getWsTenantName());
        }
    }

    private Object resolveValue(GatewayCustomAttributeEntity attr,
                                 Map<String, String> httpHeaders,
                                 Map<String, Object> transportContext,
                                 String agentName) {
        Object value = null;

        switch (attr.getValueSource()) {
            case "STATIC" -> value = attr.getDefaultValue();

            case "HEADER" -> {
                String key = attr.getSourceKey();
                if (key == null) break;

                if (httpHeaders != null) {
                    value = httpHeaders.get(key);
                    if (value == null) {
                        for (Map.Entry<String, String> entry : httpHeaders.entrySet()) {
                            if (entry.getKey().equalsIgnoreCase(key)) {
                                value = entry.getValue();
                                break;
                            }
                        }
                    }
                }

                if (value == null && transportContext != null) {
                    Object tcVal = transportContext.get(key);
                    if (tcVal != null) {
                        value = String.valueOf(tcVal);
                    }
                }
            }

            case "AGENT_FIELD" -> {
                value = resolveAgentField(agentName, attr.getSourceKey());
            }
        }

        if (value == null && attr.getDefaultValue() != null) {
            value = attr.getDefaultValue();
        }

        return value;
    }

    private Object resolveAgentField(String agentName, String fieldName) {
        if (agentName == null || fieldName == null) return null;
        try {
            List<GatewayAgentEntity> agents = agentRegistryService.findAgentsByName(agentName);
            if (agents == null || agents.isEmpty()) return null;
            GatewayAgentEntity agent = agents.get(0);
            return switch (fieldName) {
                case "totalRequests" -> agent.getTotalRequests();
                case "totalSessions" -> agent.getTotalSessions();
                case "status" -> agent.getStatus();
                case "approvalStatus" -> agent.getApprovalStatus();
                case "protocolVersion" -> agent.getProtocolVersion();
                case "agentVersion" -> agent.getAgentVersion();
                case "firstSeenAt" -> agent.getFirstSeenAt() != null
                        ? agent.getFirstSeenAt().toString() : null;
                case "lastSeenAt" -> agent.getLastSeenAt() != null
                        ? agent.getLastSeenAt().toString() : null;
                default -> {
                    log.debug("Unknown agent field '{}' requested for attribute resolution", fieldName);
                    yield null;
                }
            };
        } catch (Exception e) {
            log.warn("Failed to resolve agent field '{}' for agent '{}': {}",
                    fieldName, agentName, e.getMessage());
            return null;
        }
    }

    private Object coerce(Object value, String dataType) {
        if (value == null) return null;
        String str = String.valueOf(value);
        return switch (dataType) {
            case "INTEGER" -> {
                try {
                    yield Long.parseLong(str);
                } catch (NumberFormatException e) {
                    log.debug("Could not coerce '{}' to INTEGER, keeping as string", str);
                    yield str;
                }
            }
            case "BOOLEAN" -> Boolean.parseBoolean(str);
            default -> str;
        };
    }

    private List<GatewayCustomAttributeEntity> enabledFor(String tenant) {
        if (tenant == null || tenant.isBlank()) {
            return List.of();
        }
        long now = System.currentTimeMillis();
        Cached cached = cache.get(tenant);
        if (cached != null && now - cached.at() < CACHE_TTL_MS) {
            return cached.rows();
        }
        List<GatewayCustomAttributeEntity> rows =
                List.copyOf(repository.findByEnabledTrueAndWsTenantNameOrderByAttributeNameAsc(tenant));
        cache.put(tenant, new Cached(rows, now));
        return rows;
    }

    private void invalidateCache() {
        cache.clear();
    }

    /**
     * A name the gateway keeps for its own values: one of the built-in context names in any case, so look-alikes
     * don't confuse, or a name starting with "intent" (any case). Null when the name is allowed, else C1.
     */
    static String reservedNameError(String name) {
        return isReserved(name) ? RESERVED : null;
    }

    static boolean isReserved(String name) {
        if (name == null) {
            return false;
        }
        if (com.ws.wsAgenticSecurityGateway.intent.model.IntentFacts.isReserved(name)) {
            return true;
        }
        for (String builtIn : CedarPolicyEngine.CONTEXT_NAMES) {
            if (builtIn.equalsIgnoreCase(name)) {
                return true;
            }
        }
        return false;
    }

    private String validate(GatewayCustomAttributeEntity attr, boolean isUpdate) {
        if (attr.getAttributeName() == null || attr.getAttributeName().isBlank()) {
            return "attributeName is required";
        }
        if (!VALID_ATTR_NAME.matcher(attr.getAttributeName()).matches()) {
            return "attributeName must be alphanumeric with underscores, starting with a letter (e.g., 'riskScore', 'department_code')";
        }
        String reserved = reservedNameError(attr.getAttributeName());
        if (reserved != null) {
            return reserved;
        }
        if (!isUpdate && repository.existsByAttributeNameAndWsTenantName(attr.getAttributeName(), TenantContext.get())) {
            return "Attribute '" + attr.getAttributeName() + "' already exists";
        }
        if (attr.getDataType() == null || !VALID_DATA_TYPES.contains(attr.getDataType().toUpperCase())) {
            return "dataType is required and must be one of: " + VALID_DATA_TYPES;
        }
        if (attr.getValueSource() == null || !VALID_VALUE_SOURCES.contains(attr.getValueSource().toUpperCase())) {
            return "valueSource is required and must be one of: " + VALID_VALUE_SOURCES;
        }

        return validateSourceKey(attr);
    }

    private String validateSourceKey(GatewayCustomAttributeEntity attr) {
        String source = attr.getValueSource() != null ? attr.getValueSource().toUpperCase() : "";
        switch (source) {
            case "STATIC" -> {
                if (attr.getDefaultValue() == null || attr.getDefaultValue().isBlank()) {
                    return "defaultValue is required for STATIC value source";
                }
            }
            case "HEADER" -> {
                if (attr.getSourceKey() == null || attr.getSourceKey().isBlank()) {
                    return "sourceKey (HTTP header name) is required for HEADER value source";
                }
            }
            case "AGENT_FIELD" -> {
                if (attr.getSourceKey() == null || attr.getSourceKey().isBlank()) {
                    return "sourceKey (agent field name) is required for AGENT_FIELD value source";
                }
                if (!VALID_AGENT_FIELDS.contains(attr.getSourceKey())) {
                    return "sourceKey must be a valid agent field: " + VALID_AGENT_FIELDS;
                }
            }
        }
        return null;
    }

    public record AttributeResult(boolean success, GatewayCustomAttributeEntity attribute, String error) {
        public static AttributeResult success(GatewayCustomAttributeEntity attr) {
            return new AttributeResult(true, attr, null);
        }

        public static AttributeResult error(String error) {
            return new AttributeResult(false, null, error);
        }
    }
}
