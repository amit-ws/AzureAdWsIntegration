package com.ws.wsAgenticSecurityGateway.audit.service;

import com.fasterxml.jackson.databind.node.IntNode;
import com.fasterxml.jackson.databind.node.TextNode;
import com.ws.wsAgenticSecurityGateway.common.crypto.SecretCryptoService;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Arrays;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/** Build order step 58, checked by build order step 108: a kept match is recognised under the key it names. */
class RecordValueMatcherTest {

    private static byte[] key(int fill) {
        byte[] k = new byte[32];
        Arrays.fill(k, (byte) fill);
        return k;
    }

    @Test
    @DisplayName("A kept match is this value's under the key it names, after a rotation too; any other value isn't")
    void sameValue() {
        SecretCryptoService crypto = mock(SecretCryptoService.class);
        doThrow(new IllegalStateException("no such key")).when(crypto).purposeKey(anyString(), anyString());
        doReturn(key(1)).when(crypto).purposeKey("dk-0", RecordValueMatcher.PURPOSE);
        doReturn(key(2)).when(crypto).purposeKey("dk-1", RecordValueMatcher.PURPOSE);
        RecordValueMatcher matcher = new RecordValueMatcher(crypto);

        when(crypto.activeKeyId("acme")).thenReturn("dk-0");
        String before = matcher.match("acme", RecordInputs.canonical(TextNode.valueOf("F")));
        when(crypto.activeKeyId("acme")).thenReturn("dk-1");
        String after = matcher.match("acme", RecordInputs.canonical(IntNode.valueOf(10)));

        assertThat(before).startsWith("dk-0:");
        assertThat(matcher.sameValue(before, TextNode.valueOf("F"))).isTrue();
        assertThat(matcher.sameValue(before, TextNode.valueOf("f"))).isFalse();
        assertThat(matcher.sameValue(before, TextNode.valueOf("G"))).isFalse();
        assertThat(matcher.sameValue(after, TextNode.valueOf("10"))).isTrue();
        assertThat(matcher.sameValue(after, IntNode.valueOf(11))).isFalse();
        // A match naming another key, no key, no fingerprint or a key that can't be read is never this value's.
        assertThat(matcher.sameValue("dk-1" + before.substring(4), TextNode.valueOf("F"))).isFalse();
        assertThat(matcher.sameValue("dk-9" + before.substring(4), TextNode.valueOf("F"))).isFalse();
        assertThat(matcher.sameValue(before.substring(4), TextNode.valueOf("F"))).isFalse();
        assertThat(matcher.sameValue("dk-0:", TextNode.valueOf("F"))).isFalse();
        assertThat(matcher.sameValue(null, TextNode.valueOf("F"))).isFalse();
        assertThat(matcher.sameValue(before, null)).isFalse();
    }
}
