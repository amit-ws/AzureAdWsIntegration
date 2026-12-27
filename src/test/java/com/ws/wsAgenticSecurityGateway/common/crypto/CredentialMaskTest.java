package com.ws.wsAgenticSecurityGateway.common.crypto;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * What goes to a server or an agent with a call is known by name, found in every way it may be written back, and
 * nothing else is touched: an answer's ordinary words must reach the agent as they were sent.
 */
class CredentialMaskTest {

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final String GONE = "[credential removed]";

    private static CredentialMask key(String value) {
        return CredentialMask.sentWith("https://h.test/mcp?apikey=" + URLEncoder.encode(value, StandardCharsets.UTF_8),
                null);
    }

    @Test
    @DisplayName("the address's key and password and the headers' credentials are hidden; every other setting stays")
    void whatGoesWithACall() {
        CredentialMask sent = CredentialMask.sentWith(
                "https://bot:Pw-Address-1177@h.test:8443/mcp?apikey=Qk-Query-2288&market=europe-west#part",
                Map.of("Authorization", "Bearer Tk-Header-3399", "X-Tenant", "northwind-trading"));
        assertThat(sent.mask("Pw-Address-1177 Qk-Query-2288 Tk-Header-3399 europe-west northwind-trading h.test"))
                .isEqualTo(GONE + " " + GONE + " " + GONE + " europe-west northwind-trading h.test");
        assertThat(sent.mask("Authorization: Bearer Tk-Header-3399")).isEqualTo("Authorization: " + GONE);
        assertThat(sent.isEmpty()).isFalse();
    }

    @ParameterizedTest
    @ValueSource(strings = {"apikey", "api_key", "API-KEY", "X-Api-Key", "key", "Authorization", "Proxy-Authorization",
            "token", "access_token", "accessToken", "client_secret", "password", "X-Auth-Key", "X-Auth-Token",
            "session_id", "Cookie", "subscription-key", "keyword_token"})
    @DisplayName("names that hold a credential")
    void namesThatHoldOne(String name) {
        assertThat(CredentialMask.namesACredential(name)).isTrue();
        assertThat(CredentialMask.sentWith(null, Map.of(name, "Vv-Value-4400")).mask("a Vv-Value-4400 b"))
                .isEqualTo("a " + GONE + " b");
    }

    @ParameterizedTest
    @ValueSource(strings = {"keywords", "searchKeywords", "keyword", "author", "authority", "X-Auth-User",
            "X-Auth-Email", "auth_type", "tokenType", "token_endpoint", "authUrl", "session-timeout", "tokenizer",
            "symbol", "region", "Accept"})
    @DisplayName("names that only mention one, or only look like it: their values are ordinary words in an answer")
    void namesThatDont(String name) {
        assertThat(CredentialMask.namesACredential(name)).isFalse();
        assertThat(CredentialMask.sentWith("https://h.test/mcp?" + name + "=technology", Map.of(name, "technology"))
                .mask("news about technology")).isEqualTo("news about technology");
    }

    @Test
    @DisplayName("found however it's written back: as it is, percent-encoded, or escaped inside a kept JSON text")
    void everySpelling() {
        String value = "Ab+cd/ef=\"Gh\" ij&k";
        CredentialMask sent = key(value);
        for (String written : List.of(value, "Ab%2Bcd%2Fef%3D%22Gh%22+ij%26k", "Ab%2bcd%2fef%3d%22Gh%22%20ij%26k",
                "Ab+cd\\/ef=\\\"Gh\\\" ij&k", "Ab\\u002Bcd\\u002fef\\u003d\\u0022Gh\\u0022\\u0020ij\\u0026k")) {
            assertThat(sent.mask("<" + written + ">")).as(written).isEqualTo("<" + GONE + ">");
        }
        assertThat(sent.mask("Ab+cd/ef=\"Gh\" ij")).as("a part of it isn't it").isEqualTo("Ab+cd/ef=\"Gh\" ij");
    }

    @Test
    @DisplayName("an address Java's own reader refuses is still searched, so its key is known")
    void anAddressThatIsntStrictlyValid() {
        CredentialMask sent = CredentialMask.sentWith("https://h.test/mcp?apikey=Nv|Key 5511&x=1", null);
        assertThat(sent.mask("your key Nv|Key 5511 is over its limit")).isEqualTo("your key " + GONE
                + " is over its limit");
        assertThat(CredentialMask.sentWith("not an address", null).isEmpty()).isTrue();
        assertThat(CredentialMask.sentWith("", null).isEmpty()).isTrue();
        assertThat(CredentialMask.sentWith(null, null).isEmpty()).isTrue();
    }

    @Test
    @DisplayName("the credential after any scheme word is known by itself; a value of several words isn't split")
    void afterAnySchemeWord() {
        assertThat(CredentialMask.sentWith(null, Map.of("Authorization", "ApiKey Sc-Value-6622"))
                .mask("bad key Sc-Value-6622")).isEqualTo("bad key " + GONE);
        CredentialMask phrase = CredentialMask.sentWith(null, Map.of("X-Api-Key", "winter sunshine valley"));
        assertThat(phrase.mask("sunshine valley hotels")).isEqualTo("sunshine valley hotels");
        assertThat(phrase.mask("got winter sunshine valley")).isEqualTo("got " + GONE);
    }

    @Test
    @DisplayName("two sets together hide both, a longer value before a shorter one inside it")
    void together() {
        CredentialMask both = key("Lg-Value-7733").and(CredentialMask.sentWith(null,
                Map.of("token", "Lg-Value-7733-and-more")));
        assertThat(both.mask("Lg-Value-7733-and-more, Lg-Value-7733")).isEqualTo(GONE + ", " + GONE);
        assertThat(CredentialMask.NONE.and(CredentialMask.NONE).isEmpty()).isTrue();
    }

    @Test
    @DisplayName("in JSON: string values, member names and a number that is the key; the rest keeps its kind and order")
    void inJson() throws Exception {
        CredentialMask sent = key("Js-Tree-8844").and(key("8800112233"));
        JsonNode answer = JSON.readTree("{\"n\":3,\"Js-Tree-8844\":[true,\"is Js-Tree-8844 ok\",null,1.50],"
                + "\"id\":8800112233,\"count\":88001122334}");
        assertThat(sent.maskTree(answer).toString()).isEqualTo("{\"n\":3,\"" + GONE + "\":[true,\"is " + GONE
                + " ok\",null,1.5],\"id\":\"" + GONE + "\",\"count\":88001122334}");
        assertThat(answer.toString()).as("what was read isn't changed").contains("Js-Tree-8844");
    }

    @Test
    @DisplayName("with nothing to replace, the very same text and tree come back")
    void untouchedWhenClean() throws Exception {
        String text = new String("nothing of the kind here");
        JsonNode tree = JSON.readTree("{\"a\":[1,{\"b\":\"c\"}]}");
        for (CredentialMask mask : List.of(CredentialMask.NONE, key("Cl-Value-9955"))) {
            assertThat(mask.mask(text)).isSameAs(text);
            assertThat(mask.maskTree(tree)).isSameAs(tree);
            assertThat(mask.mask(null)).isNull();
            assertThat(mask.maskTree(null)).isNull();
        }
    }

    @Test
    @DisplayName("short values are left alone, and it never shows what it holds")
    void shortValuesAndPrinting() {
        assertThat(key("shorty7").isEmpty()).isTrue();
        assertThat(key("Pr-Value-1066").toString()).isEqualTo("CredentialMask[1 value(s)]");
    }
}
