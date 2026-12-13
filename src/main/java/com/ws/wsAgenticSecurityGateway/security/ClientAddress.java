package com.ws.wsAgenticSecurityGateway.security;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The address a request came from, for the gateway's records and rules (M1). It is the connection's own address unless
 * the connection came from a proxy the gateway is set to trust. In that case it is the address that proxy says it
 * forwarded for: X-Forwarded-For is read from the right, past every trusted proxy, as Tomcat's and nginx's own handling
 * of the header does. On a direct connection, whatever a client writes in X-Forwarded-For is ignored (M1 review: the
 * first address in the header was recorded as written, so a sender chose the address their own requests were recorded
 * with, and a long one stopped their session being registered). A value that isn't an IP address is never looked up and
 * never recorded.
 * <p>Trusted proxies come from {@code ws.gateway.trusted-proxies}: addresses or CIDR ranges, comma-separated, none by
 * default (the check of the M1 final review's fixes: trusting this machine by default let every agent on it choose the
 * address the rules match on). A gateway behind a load balancer or ingress lists that proxy's own addresses there; until
 * it does, the records and the rules see the proxy's address. Any caller inside a listed address or range can set the
 * address the records and the rules see, so list only the proxies themselves and keep callers from reaching the gateway
 * around them (for example with a network policy).
 * <p>Every address the gateway records or gives to the rules (a request's source address) is read here (M1 final
 * review: with Tomcat's own reading of forwarded addresses switched off, places that read the connection's address
 * themselves gave the rules and some records a proxy's address). Forwarding headers are kept out of the headers the
 * rules can read ({@link #ADDRESS_HEADERS}). Where a request from this machine is trusted (the first-sign-in setup
 * check), {@link #fromThisMachineOnly} is asked instead, whichever proxies are listed.
 */
@Component
public class ClientAddress {

    /** This machine, for a deployment whose proxy runs on the same machine (see {@link #loopbackOnly}). */
    static final String LOOPBACK = "127.0.0.1,::1";

    private static final Pattern IPV4 = Pattern.compile(
            "(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)(\\.(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)){3}");
    /** An IPv4 address followed by a port, as some load balancers write each address. */
    private static final Pattern IPV4_WITH_PORT = Pattern.compile("([0-9.]+):\\d{1,5}");
    /** An IPv6 address in brackets, with or without a port. */
    private static final Pattern BRACKETED = Pattern.compile("\\[([0-9A-Fa-f:.]+)](?::\\d{1,5})?");
    private static final Pattern IPV6 = Pattern.compile("[0-9A-Fa-f:.]+");
    /** The longest an IP address is written: an IPv6 address ending in an IPv4 one. */
    private static final int LONGEST = 45;

    /** The headers proxies use to pass on a caller's address, by lower-case name. */
    public static final Set<String> ADDRESS_HEADERS = Set.of("x-forwarded-for", "forwarded", "x-real-ip",
            "true-client-ip", "x-client-ip", "client-ip", "cf-connecting-ip", "fastly-client-ip", "x-cluster-client-ip",
            "x-original-forwarded-for");

    private final List<Range> trusted;

    public ClientAddress(@Value("${ws.gateway.trusted-proxies:}") String trustedProxies) {
        List<Range> ranges = new ArrayList<>();
        if (trustedProxies != null) {
            for (String entry : trustedProxies.split(",")) {
                if (!entry.isBlank()) {
                    ranges.add(Range.parse(entry.trim()));
                }
            }
        }
        this.trusted = List.copyOf(ranges);
    }

    /** Trusting only this machine as a proxy, as a deployment whose proxy runs on the same machine would list it. */
    public static ClientAddress loopbackOnly() {
        return new ClientAddress(LOOPBACK);
    }

    /**
     * Whether {@code written} is the address this machine's own programs connect from: 127.0.0.1 or ::1, however it is
     * written (::1 in full, the IPv6 form ::ffff:127.0.0.1, with brackets or a port). Other 127.x addresses are not
     * (check of the M1 fixes): a sidecar in the same pod may connect from one of them, as Istio's does in its default
     * setup from 127.0.0.6, and pass on every caller from there. A sidecar or proxy that connects from 127.0.0.1 itself
     * still looks like this machine (see {@link #fromThisMachineOnly}). Anything that isn't an IP address is not;
     * nothing is looked up.
     */
    public static boolean isThisMachine(String written) {
        byte[] bytes = bytesOf(literal(written));
        if (bytes == null) {
            return false;
        }
        if (bytes.length == 4) {
            return bytes[0] == 127 && bytes[1] == 0 && bytes[2] == 0 && bytes[3] == 1;
        }
        for (int i = 0; i < 15; i++) {
            if (bytes[i] != 0) {
                return false;
            }
        }
        return bytes[15] == 1;
    }

    /**
     * Whether {@code request} comes from this machine and names no other: the connection itself is from this machine
     * ({@link #isThisMachine}), and every address a forwarding header names ({@link #ADDRESS_HEADERS}) is too. A header
     * entry that is empty or isn't an address, a trailing one included, counts as naming somewhere else. For checks that
     * trust a request from this machine, so a proxy on this machine that passes on a caller from elsewhere, in any of
     * these headers, is refused whichever proxies are listed (check of the M1 final review's fixes). A proxy that
     * connects from 127.0.0.1 or ::1 and passes on no address at all still makes its callers look local.
     */
    public static boolean fromThisMachineOnly(HttpServletRequest request) {
        if (request == null || !isThisMachine(request.getRemoteAddr())) {
            return false;
        }
        Enumeration<String> names = request.getHeaderNames();
        if (names == null) {
            return true;
        }
        while (names.hasMoreElements()) {
            String name = names.nextElement();
            if (name == null || !ADDRESS_HEADERS.contains(name.toLowerCase(Locale.ROOT))) {
                continue;
            }
            boolean forwardedSyntax = "forwarded".equalsIgnoreCase(name);
            Enumeration<String> values = request.getHeaders(name);
            while (values != null && values.hasMoreElements()) {
                String value = values.nextElement();
                if (value == null) {
                    continue;
                }
                for (String named : forwardedSyntax ? forwardedFor(value) : List.of(value.split(",", -1))) {
                    if (!isThisMachine(named)) {   // an empty or unreadable entry, a trailing one included, refuses too
                        return false;
                    }
                }
            }
        }
        return true;
    }

    /**
     * The {@code for=} values of a {@code Forwarded} header (RFC 7239), quotes removed. An element with no
     * {@code for=} names no one.
     */
    private static List<String> forwardedFor(String value) {
        List<String> named = new ArrayList<>();
        for (String element : value.split(",")) {
            for (String pair : element.split(";")) {
                int equals = pair.indexOf('=');
                if (equals > 0 && "for".equalsIgnoreCase(pair.substring(0, equals).trim())) {
                    String address = pair.substring(equals + 1).trim();
                    if (address.length() >= 2 && address.startsWith("\"") && address.endsWith("\"")) {
                        address = address.substring(1, address.length() - 1);
                    }
                    named.add(address.isEmpty() ? "_" : address);
                }
            }
        }
        return named;
    }

    /** The address {@code request} came from (see the class). */
    public String of(HttpServletRequest request) {
        String peer = request.getRemoteAddr();
        byte[] peerBytes = bytesOf(literal(peer));
        if (peerBytes == null || !trusted(peerBytes)) {
            return peer;
        }
        List<String> hops = forwarded(request);
        String nearest = peer;
        for (int i = hops.size() - 1; i >= 0; i--) {
            String hop = literal(hops.get(i));
            byte[] hopBytes = bytesOf(hop);
            if (hopBytes == null) {
                // Not an address: nothing further along the header can be told, so the nearest address the gateway
                // can vouch for stands.
                return nearest;
            }
            if (!trusted(hopBytes)) {
                return hop;
            }
            nearest = hop;
        }
        return nearest;
    }

    private boolean trusted(byte[] address) {
        for (Range range : trusted) {
            if (range.contains(address)) {
                return true;
            }
        }
        return false;
    }

    /** Every address in the request's X-Forwarded-For headers, in order. */
    private static List<String> forwarded(HttpServletRequest request) {
        List<String> hops = new ArrayList<>();
        Enumeration<String> values = request.getHeaders("X-Forwarded-For");
        if (values == null) {
            return hops;
        }
        while (values.hasMoreElements()) {
            String value = values.nextElement();
            if (value == null) {
                continue;
            }
            for (String part : value.split(",")) {
                String hop = part.trim();
                if (!hop.isEmpty()) {
                    hops.add(hop);
                }
            }
        }
        return hops;
    }

    /**
     * {@code written} as an IP address with no port or brackets, or {@code null} when it isn't one. Checked by its
     * characters alone, so nothing is ever looked up.
     */
    static String literal(String written) {
        if (written == null) {
            return null;
        }
        String value = written.trim();
        if (value.isEmpty() || value.length() > LONGEST + 8) {
            return null;
        }
        Matcher bracketed = BRACKETED.matcher(value);
        if (bracketed.matches()) {
            value = bracketed.group(1);
        } else {
            Matcher withPort = IPV4_WITH_PORT.matcher(value);
            if (withPort.matches()) {
                value = withPort.group(1);
            }
        }
        if (value.length() > LONGEST) {
            return null;
        }
        if (IPV4.matcher(value).matches()) {
            return value;
        }
        if (value.indexOf(':') >= 0 && IPV6.matcher(value).matches() && startsAsAnAddress(value)
                && bytesOfIpv6(value) != null) {
            return value;
        }
        return null;
    }

    /**
     * Whether the JDK reads {@code value} as an address itself: only text starting with a hex digit or a colon is
     * parsed without a name lookup.
     */
    private static boolean startsAsAnAddress(String value) {
        char first = value.charAt(0);
        return Character.digit(first, 16) != -1 || first == ':';
    }

    /** The bytes of an address {@link #literal} accepted, or {@code null}. */
    private static byte[] bytesOf(String literal) {
        if (literal == null) {
            return null;
        }
        if (IPV4.matcher(literal).matches()) {
            String[] parts = literal.split("\\.");
            byte[] bytes = new byte[4];
            for (int i = 0; i < 4; i++) {
                bytes[i] = (byte) Integer.parseInt(parts[i]);
            }
            return bytes;
        }
        return bytesOfIpv6(literal);
    }

    /**
     * The bytes of an IPv6 address. Only called on text made of hex digits, colons and dots that contains a colon and
     * starts with a hex digit or a colon: the JDK parses such text itself and never asks a name server.
     */
    private static byte[] bytesOfIpv6(String value) {
        try {
            return InetAddress.getByName(value).getAddress();
        } catch (UnknownHostException | RuntimeException e) {
            return null;
        }
    }

    /** An address or a CIDR range of them. */
    private record Range(byte[] network, int bits) {

        static Range parse(String entry) {
            int slash = entry.indexOf('/');
            String address = slash >= 0 ? entry.substring(0, slash) : entry;
            byte[] network = bytesOf(literal(address));
            if (network == null || !literal(address).equals(address.trim())) {
                throw new IllegalArgumentException("ws.gateway.trusted-proxies: '" + entry
                        + "' isn't an IP address or a CIDR range");
            }
            int bits = network.length * 8;
            if (slash >= 0) {
                try {
                    bits = Integer.parseInt(entry.substring(slash + 1).trim());
                } catch (NumberFormatException e) {
                    bits = -1;
                }
                if (bits < 0 || bits > network.length * 8) {
                    throw new IllegalArgumentException("ws.gateway.trusted-proxies: '" + entry
                            + "' has a prefix length that doesn't fit its address");
                }
            }
            return new Range(network, bits);
        }

        boolean contains(byte[] address) {
            if (address.length != network.length) {
                return false;
            }
            int whole = bits / 8;
            for (int i = 0; i < whole; i++) {
                if (address[i] != network[i]) {
                    return false;
                }
            }
            int rest = bits % 8;
            if (rest == 0) {
                return true;
            }
            int mask = (0xFF << (8 - rest)) & 0xFF;
            return (address[whole] & mask) == (network[whole] & mask);
        }
    }
}
