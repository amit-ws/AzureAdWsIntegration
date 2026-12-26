package com.ws.wsAgenticSecurityGateway.intent.report;

import com.ws.wsAgenticSecurityGateway.intent.model.HoldCard;
import com.ws.wsAgenticSecurityGateway.intent.repository.IntentCardRepository;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.math.BigDecimal;
import java.time.Clock;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/** Build order step 115: the cards people were asked, counted by request and by reason. */
class CardCountsTest {

    private static final LocalDateTime FROM = LocalDateTime.parse("2026-12-20T00:00:00");
    private static final LocalDateTime TO = LocalDateTime.parse("2026-12-27T00:00:00");
    private final IntentCardRepository repo = mock(IntentCardRepository.class);
    private final CardCounts counts = new CardCounts(repo, Clock.fixed(Instant.parse("2026-12-27T01:00:00Z"),
            ZoneOffset.UTC));

    @Test
    @DisplayName("each request's cards come with their reason and how they ended; a reason this gateway doesn't know is "
            + "kept as another reason; no request asks the database for nothing")
    void perRequest() {
        UUID task = UUID.randomUUID();
        UUID other = UUID.randomUUID();
        UUID hold = UUID.randomUUID();
        when(repo.cardsOf("acme", List.of(task, other), LocalDateTime.parse("2026-12-27T01:00:00"))).thenReturn(
                List.<Object[]>of(new Object[]{task.toString(), hold.toString(), "SEND", "approved"},
                        new Object[]{task.toString(), UUID.randomUUID().toString(), "FROM_LATER", "waiting"}));
        Map<UUID, List<CardCounts.Card>> of = counts.of("acme", List.of(task, other));
        assertThat(of).containsOnlyKeys(task);
        assertThat(of.get(task).get(0)).isEqualTo(new CardCounts.Card(hold, HoldCard.SEND, CardCounts.Answer.APPROVED));
        assertThat(of.get(task).get(1).reason()).isNull();
        assertThat(of.get(task).get(1).answer()).isEqualTo(CardCounts.Answer.WAITING);
        assertThat(CardCounts.label(null)).isEqualTo("Another reason");
        assertThat(CardCounts.label(HoldCard.ADD)).isEqualTo("Values to add to the request");

        IntentCardRepository unused = mock(IntentCardRepository.class);
        CardCounts none = new CardCounts(unused);
        assertThat(none.of("acme", List.of())).isEmpty();
        assertThat(none.of(null, List.of(task))).isEmpty();
        assertThat(none.of("acme", null)).isEmpty();
        verifyNoInteractions(unused);
    }

    @Test
    @DisplayName("a list's summary: requests that change or send, look-ups and, only when there are any, requests that "
            + "couldn't be read; the average over every request, asked or not; the most cards of one; then why")
    @SuppressWarnings("unchecked")
    void summary() {
        when(repo.perRequest(any(), any(), any(), any(), any(), any(), any(), any(), any(), any(), any()))
                .thenReturn(List.<Object[]>of(new Object[]{"act", 3L, 3L, new BigDecimal("5"), 2L},
                        new Object[]{"look", 5L, 1L, new BigDecimal("1"), 1L}));
        when(repo.perReason(any(), any(), any(), any(), any(), any(), any(), any(), any(), any(), any()))
                .thenReturn(List.<Object[]>of(new Object[]{"SEND", 4L, 2L, 1L, 1L, 0L, 0L},
                        new Object[]{"ADD", 2L, 0L, 0L, 0L, 1L, 1L}));
        Map<String, Object> out = counts.summary("acme", FROM, TO, null);
        List<Map<String, Object>> requests = (List<Map<String, Object>>) out.get("requests");
        assertThat(requests).extracting(m -> m.get("asks")).containsExactly("act", "look");
        assertThat(requests.get(0)).containsEntry("label", "Change or send something").containsEntry("requests", 3L)
                .containsEntry("asked", 3L).containsEntry("cards", 5L).containsEntry("average", new BigDecimal("1.67"))
                .containsEntry("most", 2L);
        assertThat((Map<String, Object>) out.get("total")).containsEntry("requests", 8L).containsEntry("asked", 4L)
                .containsEntry("cards", 6L).containsEntry("average", new BigDecimal("0.75")).containsEntry("most", 2L);
        List<Map<String, Object>> reasons = (List<Map<String, Object>>) out.get("reasons");
        assertThat(reasons.get(0)).containsEntry("card", "SEND").containsEntry("label", "Send to confirm")
                .containsEntry("cards", 4L).containsEntry("approved", 2L).containsEntry("declined", 1L)
                .containsEntry("unanswered", 1L);
        assertThat(reasons.get(1)).containsEntry("closed", 1L).containsEntry("waiting", 1L);
    }

    @Test
    @DisplayName("requests that couldn't be read have a row of their own once there is one; with no request at all there "
            + "is no average, never a made-up 0")
    @SuppressWarnings("unchecked")
    void unreadAndNone() {
        when(repo.perRequest(any(), any(), any(), any(), any(), any(), any(), any(), any(), any(), any()))
                .thenReturn(List.<Object[]>of(new Object[]{"unread", 1L, 1L, new BigDecimal("3"), 3L}));
        when(repo.perReason(any(), any(), any(), any(), any(), any(), any(), any(), any(), any(), any()))
                .thenReturn(List.of());
        Map<String, Object> out = counts.summary("acme", FROM, TO, RunFilter.NONE);
        List<Map<String, Object>> requests = (List<Map<String, Object>>) out.get("requests");
        assertThat(requests).extracting(m -> m.get("label")).containsExactly("Change or send something",
                "Only look things up", "Couldn't be read");
        assertThat(requests.get(0).get("average")).isNull();
        assertThat((Map<String, Object>) out.get("total")).containsEntry("most", 3L);
        assertThat(CardCounts.average(0, 0)).isNull();
        assertThat(CardCounts.average(0, 4)).isEqualTo(new BigDecimal("0.00"));
    }
}
