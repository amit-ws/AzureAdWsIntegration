package com.ws.wsAgenticSecurityGateway.pdp;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The policy engine stands alone (engine plan step 47, M6): nothing in the pdp package names the intent package, by
 * import or by full name. The gateway's own rules, the request values and the sample request come in through the
 * pdp's own interfaces (SystemRules, PolicyValueNames, SampleRequestValues), which the intent side implements.
 */
class PdpStandsAloneTest {

    private static final Path PDP = Path.of("src/main/java/com/ws/wsAgenticSecurityGateway/pdp");

    @Test
    @DisplayName("no file in the pdp package names the intent package")
    void pdpNamesNoIntent() throws IOException {
        List<String> found = new ArrayList<>();
        List<Path> files;
        try (Stream<Path> walk = Files.walk(PDP)) {
            files = walk.filter(p -> p.toString().endsWith(".java")).toList();
        }
        for (Path f : files) {
            List<String> lines = Files.readAllLines(f, StandardCharsets.UTF_8);
            for (int i = 0; i < lines.size(); i++) {
                if (lines.get(i).contains("wsAgenticSecurityGateway.intent")) {
                    found.add(PDP.relativize(f) + ":" + (i + 1));
                }
            }
        }
        assertThat(files).as("the scan reads the pdp package itself").hasSizeGreaterThan(20);
        assertThat(found).as("pdp files naming the intent package").isEmpty();
    }
}
