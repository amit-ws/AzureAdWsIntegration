package com.ws.wsAgenticSecurityGateway.protocol.mcp.inbound;

import com.ws.wsAgenticSecurityGateway.capabilityRegistry.model.CapabilityDescriptor;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.model.UriTemplates;

import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Which published resource an address an agent reads is for (build order step 85), the same on every MCP door.
 *
 * <ol>
 *   <li>A plain resource published at exactly this address.</li>
 *   <li>Otherwise the one address template it fits (RFC 6570 simple expressions, read as {@link UriTemplates} reads
 *       them), whose variables its parts give values to.</li>
 *   <li>An address that fits more than one template can't be told apart, and one that fits only templates whose parts
 *       the gateway can't read can't be checked: neither is read, and the agent is told why in plain words.</li>
 *   <li>An address that fits nothing published is not found, as before.</li>
 * </ol>
 */
public final class ResourceAddresses {

    private ResourceAddresses() {
    }

    /**
     * Where an address goes.
     *
     * @param publicName the published resource or template it is for; null when it is for none
     * @param refusal    why it can't be read, in plain words; null when it can be, or isn't found
     */
    public record Resolution(String publicName, String refusal) {

        static Resolution none() {
            return new Resolution(null, null);
        }
    }

    /** The published resource or template this address is for, among the registry's resources. */
    public static Resolution resolve(String address, List<CapabilityDescriptor> resources) {
        if (address == null || resources == null) {
            return Resolution.none();
        }
        if (!UriTemplates.isTemplate(address)) {
            for (CapabilityDescriptor d : resources) {
                String uri = d.getResourceUri();
                if (uri != null && !UriTemplates.isTemplate(uri) && uri.equals(address)) {
                    return new Resolution(d.getPublicName(), null);
                }
            }
        }
        String fits = null;
        int fitting = 0;
        int unreadable = 0;
        for (CapabilityDescriptor d : resources) {
            String uri = d.getResourceUri();
            if (!UriTemplates.isTemplate(uri)) {
                continue;
            }
            Optional<UriTemplates.Template> t = UriTemplates.parse(uri);
            Optional<Map<String, String>> values = t.flatMap(x -> x.match(address));
            if (values.isPresent()) {
                fitting++;
                fits = d.getPublicName();
            } else if (UriTemplates.looseFit(uri, address)) {
                unreadable++; // it may be the one meant, but its parts can't be read
            }
        }
        if (fitting + unreadable == 0) {
            return Resolution.none();
        }
        if (fitting == 1 && unreadable == 0) {
            return new Resolution(fits, null);
        }
        return new Resolution(null, fitting == 0 ? UriTemplates.UNREADABLE : UriTemplates.FITS_SEVERAL);
    }
}
