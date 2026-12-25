package com.ws.wsAgenticSecurityGateway.intent.report;

import com.ws.wsAgenticSecurityGateway.intent.capture.Grammar;
import com.ws.wsAgenticSecurityGateway.intent.capture.ReaderHealth;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Build order step 19: how the Request reader card words the reader and the counts. Plain names only (no recorded
 * capture cause, no model internals); reading time only from successful reads; a reason this version doesn't know
 * counts as "Other"; the days are kept between 1 and 30.
 */
class ReaderReportServiceTest {

    @SuppressWarnings("unchecked")
    private static Map<String, Object> map(Object o) {
        return (Map<String, Object>) o;
    }

    @Test
    @DisplayName("rows by outcome: read vs fell back, reasons in a fixed order, the same reason merged")
    void reads() {
        Map<String, Object> r = ReaderReportService.reads(List.of(
                new Object[]{"timeout", 3L, 3L, 4001.0, 4009.0},
                new Object[]{"MODEL", 10L, 8L, 1619.4, 2131.6},
                new Object[]{"model-down", 2L, 2L, 3.0, 4.0},
                new Object[]{"not-configured", 1L, 1L, 1.0, 1.0},
                new Object[]{"", 1L, 0L, null, null},
                new Object[]{"model-mismatch", 1L, 1L, 900.0, 900.0}));
        assertThat(r.get("total")).isEqualTo(18L);
        assertThat(r.get("read")).isEqualTo(10L);
        assertThat(r.get("fellBack")).isEqualTo(8L);
        assertThat(r.get("byReason")).isEqualTo(List.of(
                Map.of("code", "unavailable", "label", "Reader unavailable", "count", 3L),
                Map.of("code", "wrong-model", "label", "The reader ran another model", "count", 1L),
                Map.of("code", "slow", "label", "Too slow", "count", 3L),
                Map.of("code", "other", "label", "Other", "count", 1L)));
        assertThat(map(r.get("readTime"))).containsEntry("p50Ms", 1619L).containsEntry("p95Ms", 2132L)
                .containsEntry("of", 8L);
    }

    @Test
    @DisplayName("successful reads with no recorded time: no reading time shown, never a fallback's time")
    void noTimes() {
        Map<String, Object> r = ReaderReportService.reads(List.<Object[]>of(
                new Object[]{"MODEL", 4L, 0L, null, null},
                new Object[]{"timeout", 2L, 2L, 4000.0, 4000.0}));
        assertThat(map(r.get("readTime"))).containsEntry("p50Ms", null).containsEntry("p95Ms", null)
                .containsEntry("of", 0L);
    }

    @Test
    @DisplayName("the reader in plain words: state, the approved and running model, the last fallback's reason by "
            + "its label, never the recorded cause")
    void reader() {
        Instant at = Instant.parse("2026-12-14T10:00:00Z");
        Map<String, Object> r = ReaderReportService.reader(new ReaderHealth.Snapshot(ReaderHealth.State.WRONG_MODEL,
                at, at, null, "approved-model", "other-model", ReaderHealth.ModelCheck.DIFFERS, null,
                at.minusSeconds(60), at.minusSeconds(5), "model-mismatch", 20, 4000));
        assertThat(r).containsEntry("state", "wrong-model").containsEntry("since", "2026-12-14T10:00:00Z")
                .containsEntry("lastSuccessAt", "2026-12-14T09:59:00Z");
        assertThat(map(r.get("model"))).containsEntry("approved", "approved-model")
                .containsEntry("running", "other-model").containsEntry("check", "differs");
        assertThat(map(r.get("lastFallback"))).isEqualTo(Map.of("at", "2026-12-14T09:59:55Z", "code", "wrong-model",
                "label", "The reader ran another model"));
        assertThat(r.toString()).doesNotContain("model-mismatch");

        Map<String, Object> notSetUp = ReaderReportService.reader(new ReaderHealth.Snapshot(
                ReaderHealth.State.NOT_SET_UP, at, at, "No reader address is set.", "approved-model", null,
                ReaderHealth.ModelCheck.UNKNOWN, null, null, null, null, 0, 4000));
        assertThat(notSetUp).containsEntry("state", "not-set-up").containsEntry("lastFallback", null)
                .containsEntry("checkEverySeconds", 0L);
        assertThat(map(map(notSetUp.get("model")).get("file"))).containsEntry("check", "unknown");
    }

    @Test
    @DisplayName("step 76: the model file in plain words: whether it is the approved one, its name on its own, both "
            + "fingerprints and when it was measured; a fallback for another file by its label, never the cause")
    void modelFile() {
        Instant at = Instant.parse("2026-12-21T10:00:00Z");
        String approved = "a".repeat(64);
        String other = "b".repeat(64);
        ReaderHealth.FileView differs = new ReaderHealth.FileView(ReaderHealth.FileCheck.DIFFERS, null,
                "/srv/models/other-model.gguf", approved, other, at.minusSeconds(30), 1234L);
        Map<String, Object> r = ReaderReportService.reader(new ReaderHealth.Snapshot(ReaderHealth.State.WRONG_FILE,
                at, at, null, "approved-model", "approved-model", ReaderHealth.ModelCheck.MATCHES, differs,
                at.minusSeconds(60), at.minusSeconds(5), "model-file-mismatch", 20, 4000));
        assertThat(r).containsEntry("state", "wrong-file");
        assertThat(map(map(r.get("model")).get("file"))).containsEntry("check", "differs")
                .containsEntry("name", "other-model.gguf").containsEntry("path", "/srv/models/other-model.gguf")
                .containsEntry("approved", approved).containsEntry("measured", other)
                .containsEntry("measuredAt", "2026-12-21T09:59:30Z").containsEntry("bytes", 1234L)
                .containsEntry("detail", null);
        assertThat(map(r.get("lastFallback"))).containsEntry("code", "wrong-file")
                .containsEntry("label", "The reader ran another model file");
        assertThat(r.toString()).doesNotContain("model-file-mismatch");

        ReaderHealth.FileView unchecked = new ReaderHealth.FileView(ReaderHealth.FileCheck.UNKNOWN,
                "It doesn't say which model file it loaded.", null, approved, null, null, null);
        Map<String, Object> u = ReaderReportService.reader(new ReaderHealth.Snapshot(ReaderHealth.State.FILE_UNCHECKED,
                at, at, "It doesn't say which model file it loaded.", "approved-model", "approved-model",
                ReaderHealth.ModelCheck.MATCHES, unchecked, null, at, "model-file-unchecked", 20, 4000));
        assertThat(u).containsEntry("state", "file-unchecked");
        assertThat(map(map(u.get("model")).get("file"))).containsEntry("check", "unknown").containsEntry("name", null)
                .containsEntry("detail", "It doesn't say which model file it loaded.");
        assertThat(map(u.get("lastFallback"))).containsEntry("code", "file-unchecked")
                .containsEntry("label", "The reader's model file couldn't be checked");
    }

    @Test
    @DisplayName("step 68: the cue words, read-only, by group, from the grammar the scanner reads: every list it shows in "
            + "exactly one group, none empty, with what they do and that they can't be changed here")
    @SuppressWarnings("unchecked")
    void cues() {
        Map<String, Object> c = ReaderReportService.cues(Grammar.english());
        assertThat(c).containsEntry("language", "en").containsEntry("note", ReaderReportService.CUES_NOTE);
        List<Map<String, Object>> groups = (List<Map<String, Object>>) c.get("groups");
        assertThat(groups).extracting(g -> g.get("title")).containsExactly("Not to be done", "Values left out",
                "Phrases that aren't a no", "Questions", "Questions, before who is asked about",
                "Requests, not questions", "Asking about something", "Conditions",
                "Pointing at something said before", "Saying which one is meant");
        assertThat(groups).allSatisfy(g -> assertThat((List<String>) g.get("words")).isNotEmpty()
                .doesNotHaveDuplicates());
        assertThat((List<String>) groups.get(0).get("words")).contains("don't", "never");
        assertThat((List<String>) groups.get(3).get("words")).contains("what", "did");
        assertThat((List<String>) groups.get(5).get("words")).contains("please", "can");
        assertThat((List<String>) groups.get(7).get("words")).contains("if", "only if", "once", "unless");
        assertThat((List<String>) groups.get(8).get("words")).contains("it", "that", "her", "last");
        List<String> shown = new ArrayList<>();
        ReaderReportService.CUE_GROUPS.forEach(g -> shown.addAll(g.getValue()));
        assertThat(shown).doesNotHaveDuplicates()
                .containsExactlyInAnyOrderElementsOf(Grammar.english().lists().keySet());
        assertThat(ReaderReportService.CUES_NOTE).doesNotContain("grammar").doesNotContain("scanner")
                .doesNotContain("\u2014");
    }

    @Test
    @DisplayName("days kept between 1 and 30")
    void days() {
        assertThat(ReaderReportService.days(0)).isEqualTo(1);
        assertThat(ReaderReportService.days(-5)).isEqualTo(1);
        assertThat(ReaderReportService.days(7)).isEqualTo(7);
        assertThat(ReaderReportService.days(31)).isEqualTo(30);
    }
}
