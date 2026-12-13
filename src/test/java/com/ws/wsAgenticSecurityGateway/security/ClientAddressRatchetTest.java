package com.ws.wsAgenticSecurityGateway.security;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Every address the gateway records or gives to the rules is read by its one rule for forwarded addresses
 * ({@link ClientAddress}), M1 final review: with Tomcat's own reading of forwarded addresses switched off, the places
 * that still read the connection's address themselves gave the rules and some records a proxy's address. Only the rule
 * reads the connection or a forwarding header; the first-sign-in setup check asks it too. The check of those fixes
 * widened this test: a method reference, Spring's getRemoteAddress(), a header name kept in a constant, and the sibling
 * packages of the same application all count.
 */
class ClientAddressRatchetTest {

    /** The whole application: the gateway's packages and the sibling ones the same Spring Boot application scans. */
    private static final Path SOURCES = Path.of("src/main/java/com/ws");
    private static final String RULE = "wsAgenticSecurityGateway/security/ClientAddress.java";
    /** The connection's address in any spelling: a call, a method reference, or getRemoteAddress(). */
    private static final Pattern CONNECTION = Pattern.compile("getRemote(Addr|Host|Address)\\b");
    /** A forwarding header's name written anywhere as a string, constants included. */
    private static final Pattern FORWARDED_HEADER = Pattern.compile("\"(?i:x-forwarded-for|forwarded|x-real-ip"
            + "|true-client-ip|x-client-ip|client-ip|cf-connecting-ip|fastly-client-ip|x-cluster-client-ip"
            + "|x-original-forwarded-for)\"");

    @Test
    @DisplayName("nothing else reads the connection's address or a forwarding header itself")
    void onlyTheRuleReadsAddresses() throws IOException {
        List<String> found = new ArrayList<>();
        List<Path> files;
        try (Stream<Path> walk = Files.walk(SOURCES)) {
            files = walk.filter(p -> p.toString().endsWith(".java")).toList();
        }
        for (Path file : files) {
            String name = SOURCES.relativize(file).toString().replace('\\', '/');
            if (RULE.equals(name)) {
                continue;
            }
            String text = Files.readString(file, StandardCharsets.UTF_8);
            if (CONNECTION.matcher(text).find()) {
                found.add(name + ": reads the connection's address");
            }
            if (FORWARDED_HEADER.matcher(text).find()) {
                found.add(name + ": names a forwarding header");
            }
        }
        assertThat(files).as("the application's sources were found").hasSizeGreaterThan(100);
        assertThat(files).as("the rule itself was found").anyMatch(p -> SOURCES.relativize(p).toString()
                .replace('\\', '/').equals(RULE));
        assertThat(found).isEmpty();
    }
}
