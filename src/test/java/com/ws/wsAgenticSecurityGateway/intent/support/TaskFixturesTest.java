package com.ws.wsAgenticSecurityGateway.intent.support;

import com.ws.wsAgenticSecurityGateway.intent.model.TaskSpec;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskTarget;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

/** The fixtures build what they say: each span points at the words that name its value. */
class TaskFixturesTest {

    @Test
    @DisplayName("a mapped company is spanned by the name it came from, a named one by itself")
    void mappedSpansTheName() {
        String words = "buy tesla and AAPL";
        TaskSpec spec = TaskFixtures.research().words(words).mapped("TSLA", "Tesla").targets("AAPL").build();
        TaskTarget mapped = spec.targets().get(0);
        assertThat(mapped.value()).isEqualTo("TSLA");
        assertThat(mapped.prov()).isEqualTo(TaskTarget.Provenance.MAPPED);
        assertThat(words.substring(mapped.start(), mapped.end())).isEqualTo("tesla");
        TaskTarget named = spec.targets().get(1);
        assertThat(named.prov()).isEqualTo(TaskTarget.Provenance.LITERAL);
        assertThat(words.substring(named.start(), named.end())).isEqualTo("AAPL");

        TaskTarget dummy = TaskFixtures.research().mapped("TSLA", "Tesla").build().targets().get(0);
        assertThat(dummy.end() - dummy.start()).isEqualTo("Tesla".length());
    }
}
