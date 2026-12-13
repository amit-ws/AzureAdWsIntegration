package com.ws.wsAgenticSecurityGateway.common.crypto;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Known tool-server credentials (M2 Decision 37): learned from a runtime configuration under secret names only, 8
 * characters or more, and replaced in text and JSON, raw and URL-encoded, longest first.
 */
class KnownSecretsTest {

    private static final ObjectMapper JSON = new ObjectMapper();

    @AfterEach
    void forget() {
        KnownSecrets.forgetAllForTests();
    }

    @Test
    @DisplayName("learns query, user part, header and config values under secret names only")
    void learnsUnderSecretNames() {
        KnownSecrets.learn("https://u:Pw-Userinfo-9910@h.test/mcp?apikey=Qk-Query-77331&symbol=IBMCORPORATION",
                Map.of("Authorization", "Bearer Tk-Bearer-55120", "X-Api-Key", "Hd-Header-44017",
                        "Accept", "application/json-plain"),
                Map.of("client_secret", "Cf-Config-31337", "region", "europe-west-2", "port", 443));
        String text = "Pw-Userinfo-9910 Qk-Query-77331 Tk-Bearer-55120 Hd-Header-44017 Cf-Config-31337 "
                + "IBMCORPORATION application/json-plain europe-west-2";
        assertThat(KnownSecrets.mask(text)).isEqualTo("[credential removed] [credential removed] [credential removed] "
                + "[credential removed] [credential removed] IBMCORPORATION application/json-plain europe-west-2");
    }

    @Test
    @DisplayName("the token after a scheme word is learned too, and values under 8 characters are ignored")
    void schemeTokenAndShortValues() {
        KnownSecrets.learn("https://h.test/mcp?token=short", Map.of("Authorization", "Basic QmFzaWMtVG9rZW4tOTk="), null);
        assertThat(KnownSecrets.mask("sent QmFzaWMtVG9rZW4tOTk= and short"))
                .isEqualTo("sent [credential removed] and short");
    }

    @Test
    @DisplayName("masks the raw and URL-encoded forms, longest first")
    void rawEncodedLongestFirst() {
        String value = "Ab+cd/ef=Gh&ij";
        KnownSecrets.learn("https://h.test/mcp?apikey=" + URLEncoder.encode(value, StandardCharsets.UTF_8), null, null);
        KnownSecrets.learn(null, Map.of("token", "Ab+cd/ef=Gh&ij-longer"), null);
        String encoded = URLEncoder.encode(value, StandardCharsets.UTF_8);
        assertThat(KnownSecrets.mask("raw " + value + " encoded " + encoded + " longer Ab+cd/ef=Gh&ij-longer"))
                .isEqualTo("raw [credential removed] encoded [credential removed] longer [credential removed]");
    }

    @Test
    @DisplayName("a text with no known value comes back as the same instance; nothing learned, nothing changes")
    void sameInstanceWhenClean() {
        String text = new String("nothing secret here at all");
        assertThat(KnownSecrets.mask(text)).isSameAs(text);
        KnownSecrets.learn("https://h.test/mcp?apikey=Vv-Known-12345", null, null);
        assertThat(KnownSecrets.mask(text)).isSameAs(text);
        assertThat(KnownSecrets.mask(null)).isNull();
    }

    @Test
    @DisplayName("maskTree masks string values and member names, and leaves a clean tree untouched")
    void maskTree() throws Exception {
        KnownSecrets.learn("https://h.test/mcp?apikey=Mt-Tree-60606", null, null);
        JsonNode dirty = JSON.readTree("{\"a\":[1,\"x Mt-Tree-60606 y\",{\"Mt-Tree-60606\":true}],\"b\":\"clean\",\"n\":3}");
        JsonNode masked = KnownSecrets.maskTree(dirty);
        assertThat(masked.toString()).isEqualTo(
                "{\"a\":[1,\"x [credential removed] y\",{\"[credential removed]\":true}],\"b\":\"clean\",\"n\":3}");
        assertThat(dirty.toString()).as("the input is not changed").contains("Mt-Tree-60606");
        JsonNode clean = JSON.readTree("{\"a\":[1,\"x\"],\"b\":{\"c\":\"d\"}}");
        assertThat(KnownSecrets.maskTree(clean)).isSameAs(clean);
    }

    @Test
    @DisplayName("a value inside the marker is never learned as a form to replace, so earlier markers stay whole")
    void markerStaysWhole() {
        KnownSecrets.learn(null, Map.of("token", "credential removed"), null);
        assertThat(KnownSecrets.mask("[credential removed]")).isEqualTo("[credential removed]");
    }

    @Test
    @DisplayName("isSecretName answers as the storage rule always did")
    void isSecretNameKeepsTheStorageRule() {
        for (String name : new String[]{"apikey", "api_key", "API-KEY", "X-Api-Key", "Authorization", "token",
                "access_token", "client_secret", "password", "Cookie", "session-id", "bearer", "credentials", "auth"}) {
            assertThat(KnownSecrets.isSecretName(name)).as(name).isTrue();
        }
        for (String name : new String[]{"symbol", "Accept", "region", "x", "Content-Type", null}) {
            assertThat(KnownSecrets.isSecretName(name)).as(String.valueOf(name)).isFalse();
        }
    }
}
