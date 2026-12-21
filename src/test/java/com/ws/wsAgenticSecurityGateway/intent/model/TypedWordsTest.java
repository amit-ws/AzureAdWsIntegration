package com.ws.wsAgenticSecurityGateway.intent.model;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * What of the person's message they typed (build order steps 74 and 75): counts that agree with each other, a cut
 * message longer than what was read of it, and a suggestion read whole as typed. A message neither cut nor a suggestion
 * is stored exactly as before step 75.
 */
class TypedWordsTest {

    private static final ObjectMapper JSON = new ObjectMapper();

    @Test
    @DisplayName("counts are whole and agree; nothing counts as typed without readable marks")
    void counts() {
        assertThat(new TypedWords(TypedWords.Marks.MARKED, 20, 40, 1).anyPasted()).isTrue();
        assertThat(new TypedWords(TypedWords.Marks.MARKED, 20, 0, 0).anyPasted()).isFalse();
        assertThat(new TypedWords(TypedWords.Marks.NOT_MARKED, 0, 20, 1).anyPasted()).isTrue();
        assertThatThrownBy(() -> new TypedWords(null, 1, 0, 0)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new TypedWords(TypedWords.Marks.MARKED, -1, 0, 0))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new TypedWords(TypedWords.Marks.MARKED, 1, 5, 0))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new TypedWords(TypedWords.Marks.NOT_MARKED, 3, 5, 1))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    @DisplayName("Build order step 75: a cut message was longer than what was read of it, and within the most")
    void cut() {
        TypedWords cut = new TypedWords(TypedWords.Marks.MARKED, 14, 1, 1, 5000, null);
        assertThat(cut.cut()).isTrue();
        assertThat(new TypedWords(TypedWords.Marks.MARKED, 14, 1, 1).cut()).isFalse();
        assertThat(new TypedWords(TypedWords.Marks.NOT_MARKED, 0, 1, 1, TypedWords.MOST_CUT_FROM, null).cut()).isTrue();
        assertThatThrownBy(() -> new TypedWords(TypedWords.Marks.MARKED, 14, 1, 1, 15, null))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new TypedWords(TypedWords.Marks.MARKED, 14, 1, 1, -1, null))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new TypedWords(TypedWords.Marks.MARKED, 14, 1, 1, TypedWords.MOST_CUT_FROM + 1, null))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    @DisplayName("Build order step 75: a suggestion is read whole as typed: marked, nothing pasted, never cut, named")
    void suggestion() {
        assertThat(new TypedWords(TypedWords.Marks.MARKED, 30, 0, 0, 0, "research-one").suggestion())
                .isEqualTo("research-one");
        assertThatThrownBy(() -> new TypedWords(TypedWords.Marks.NOT_MARKED, 0, 30, 1, 0, "research-one"))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new TypedWords(TypedWords.Marks.MARKED, 20, 10, 1, 0, "research-one"))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new TypedWords(TypedWords.Marks.MARKED, 20, 0, 0, 5000, "research-one"))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new TypedWords(TypedWords.Marks.MARKED, 20, 0, 0, 0, " "))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    @DisplayName("Build order step 75: a message neither cut nor a suggestion is stored as before; the new parts only "
            + "when they apply")
    void stored() throws Exception {
        assertThat(JSON.writeValueAsString(new TypedWords(TypedWords.Marks.MARKED, 20, 40, 1)))
                .isEqualTo("{\"marks\":\"MARKED\",\"typed\":20,\"pasted\":40,\"pastedParts\":1}");
        assertThat(JSON.writeValueAsString(new TypedWords(TypedWords.Marks.MARKED, 14, 1, 1, 5000, null)))
                .isEqualTo("{\"marks\":\"MARKED\",\"typed\":14,\"pasted\":1,\"pastedParts\":1,\"cutFrom\":5000}");
        assertThat(JSON.writeValueAsString(new TypedWords(TypedWords.Marks.MARKED, 30, 0, 0, 0, "research-one")))
                .isEqualTo("{\"marks\":\"MARKED\",\"typed\":30,\"pasted\":0,\"pastedParts\":0,\"suggestion\":"
                        + "\"research-one\"}");
    }
}
