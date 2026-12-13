package com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.Locale;

/**
 * Where a server or agent was reached, as a digest and an origin, never the address itself: keys travel in query
 * strings, so only these two are ever kept.
 *
 * <p>The digest is s256 of the normalised scheme://host:port/path: scheme and host in lower case, the default port
 * written out, an empty path as "/", and the query, fragment and user part dropped. The origin is scheme://host, with
 * the port only when it isn't the scheme's default.
 *
 * @param s256   the digest of the normalised address
 * @param origin scheme://host[:port]
 */
public record EndpointFingerprint(String s256, String origin) {

    /** The fingerprint of an address; throws, without repeating the address, when it has no scheme or host. */
    public static EndpointFingerprint of(String address) {
        if (address == null || address.isBlank()) {
            throw new IllegalArgumentException("An empty address has no fingerprint");
        }
        URI uri;
        try {
            uri = new URI(address.trim());
        } catch (URISyntaxException e) {
            throw new IllegalArgumentException("The address can't be read as scheme://host");
        }
        String scheme = uri.getScheme();
        String host = uri.getHost();
        if (scheme == null || host == null || host.isEmpty()) {
            throw new IllegalArgumentException("The address can't be read as scheme://host");
        }
        scheme = scheme.toLowerCase(Locale.ROOT);
        host = host.toLowerCase(Locale.ROOT);
        int fallback = defaultPort(scheme);
        int port = uri.getPort() >= 0 ? uri.getPort() : fallback;
        String path = uri.getRawPath() == null || uri.getRawPath().isEmpty() ? "/" : uri.getRawPath();
        String normalised = scheme + "://" + host + (port >= 0 ? ":" + port : "") + path;
        String origin = scheme + "://" + host + (port >= 0 && port != fallback ? ":" + port : "");
        return new EndpointFingerprint(Pins.s256(normalised), origin);
    }

    /**
     * The address as kept in records: scheme://host[:port]/path, with the query, fragment and user part dropped (keys
     * travel there). An address that can't be read gives its origin's stand-in, never the text itself.
     */
    public static String address(String address) {
        try {
            URI uri = new URI(address.trim());
            if (uri.getScheme() == null || uri.getHost() == null) {
                return UNREADABLE;
            }
            return uri.getScheme() + "://" + uri.getHost() + (uri.getPort() >= 0 ? ":" + uri.getPort() : "")
                    + (uri.getRawPath() == null ? "" : uri.getRawPath());
        } catch (URISyntaxException | RuntimeException e) {
            return UNREADABLE;
        }
    }

    /** The origin for a log line; a stand-in when the address can't be read, so nothing of it is ever printed. */
    public static String originOf(String address) {
        try {
            return of(address).origin();
        } catch (RuntimeException e) {
            return UNREADABLE;
        }
    }

    /** What stands in for an address that can't be read. */
    public static final String UNREADABLE = "(an address that can't be read)";

    private static int defaultPort(String scheme) {
        return switch (scheme) {
            case "http", "ws" -> 80;
            case "https", "wss" -> 443;
            default -> -1;
        };
    }
}
