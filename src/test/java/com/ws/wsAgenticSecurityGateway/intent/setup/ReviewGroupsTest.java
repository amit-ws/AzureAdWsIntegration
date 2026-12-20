package com.ws.wsAgenticSecurityGateway.intent.setup;

import org.junit.jupiter.api.Test;

import java.time.LocalDateTime;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Groups of drafts an admin approves together with one reason (build order step 42): only reads the gateway is fairly
 * sure of, with nothing to answer, that look alike in every way their checks read; everything else is reviewed on its
 * own.
 */
class ReviewGroupsTest {

    private static final String READ_SIGNALS = "[{\"signal\":\"HINT\",\"says\":\"READ\",\"text\":\"read-only: yes\","
            + "\"where\":\"hints\",\"fromServer\":true},{\"signal\":\"VERB\",\"says\":\"READ\",\"text\":\"get\","
            + "\"where\":\"name\",\"fromServer\":true},{\"signal\":\"ROLE\",\"says\":\"TARGET\",\"text\":\"symbol\","
            + "\"where\":\"input\",\"fromServer\":true}]";

    private static IntentLabelDraftEntity read(String key) {
        return IntentLabelDraftEntity.builder().id(UUID.randomUUID()).wsTenantName("t").protocol("MCP")
                .ownerName("server").kind("TOOL").upstreamKey(key).status(IntentLabelDraftEntity.OPEN)
                .confidence("MEDIUM").effect("READ").targetArg("symbol").targetIsList(false).outsideContent(false)
                .riskTier("NONE").questionCount(0).why(SetupService.NEW).evidenceJson(READ_SIGNALS).rolesJson("[]")
                .createdAt(LocalDateTime.now()).build();
    }

    @Test
    void readsThatLookAlikeShareAGroupWithAPlainTitle() {
        ReviewGroups.Group a = ReviewGroups.of(read("GET_A"));
        ReviewGroups.Group b = ReviewGroups.of(read("GET_B"));

        assertThat(a).isNotNull();
        assertThat(b).isNotNull();
        assertThat(a.id()).isEqualTo(b.id()).hasSize(16);
        assertThat(a.title()).isEqualTo("Reads one named item. Signals: the server's read-only hint, a reading verb.");
    }

    @Test
    void whatEachInputHoldsAndValuesFoundDontSplitAGroup() {
        IntentLabelDraftEntity other = read("GET_C");
        other.setEvidenceJson(READ_SIGNALS.replace("\"says\":\"TARGET\"", "\"says\":\"SCOPE\"")
                .replace("]", ",{\"signal\":\"FOUND\",\"says\":\"EMAIL\",\"text\":\"x\",\"where\":\"y\","
                        + "\"fromServer\":true}]"));

        assertThat(ReviewGroups.of(other).id()).isEqualTo(ReviewGroups.of(read("GET_A")).id());
    }

    @Test
    void anythingTheChecksReadDifferentlySplitsTheGroup() {
        String base = ReviewGroups.of(read("GET_A")).id();
        IntentLabelDraftEntity list = read("GET_L");
        list.setTargetIsList(true);
        IntentLabelDraftEntity none = read("GET_N");
        none.setTargetArg(null);
        IntentLabelDraftEntity outside = read("GET_O");
        outside.setOutsideContent(true);
        IntentLabelDraftEntity money = read("GET_M");
        money.setEvidenceJson(READ_SIGNALS.replace("]", ",{\"signal\":\"WORD\",\"says\":\"MONEY\",\"text\":\"pay\","
                + "\"where\":\"d\",\"fromServer\":true}]"));

        assertThat(ReviewGroups.of(list).id()).isNotEqualTo(base);
        assertThat(ReviewGroups.of(none).id()).isNotEqualTo(base).isNotEqualTo(ReviewGroups.of(list).id());
        assertThat(ReviewGroups.of(outside).title()).contains("answer may carry outside content");
        assertThat(ReviewGroups.of(money).id()).isNotEqualTo(base);
        assertThat(ReviewGroups.of(money).title()).contains("mentions money");
    }

    @Test
    void changesSendsHandoversAndAnythingNotFairlySureOrWithQuestionsIsReviewedOnItsOwn() {
        IntentLabelDraftEntity write = read("SET");
        write.setEffect("WRITE");
        IntentLabelDraftEntity send = read("SEND");
        send.setEffect("SEND");
        IntentLabelDraftEntity skill = read("HAND");
        skill.setKind("SKILL");
        IntentLabelDraftEntity sure = read("SURE");
        sure.setConfidence("HIGH");
        IntentLabelDraftEntity unsure = read("UNSURE");
        unsure.setConfidence("LOW");
        IntentLabelDraftEntity flagged = read("FLAG");
        flagged.setFlags("MONEY");
        IntentLabelDraftEntity asks = read("ASKS");
        asks.setQuestionCount(1);
        IntentLabelDraftEntity retired = read("RETIRED");
        retired.setWhy("NOT_REVIEWED");
        IntentLabelDraftEntity closed = read("CLOSED");
        closed.setStatus(IntentLabelDraftEntity.CLOSED);
        IntentLabelDraftEntity caution = read("CAUTION");
        caution.setEvidenceJson(READ_SIGNALS.replace("]", ",{\"signal\":\"CAUTION\",\"says\":\"CAUTION\",\"text\":\"k\","
                + "\"where\":\"d\",\"fromServer\":true}]"));
        IntentLabelDraftEntity unreadable = read("BROKEN");
        unreadable.setEvidenceJson("{not json");

        for (IntentLabelDraftEntity d : new IntentLabelDraftEntity[]{write, send, skill, sure, unsure, flagged, asks,
                retired, closed, caution, unreadable}) {
            assertThat(ReviewGroups.of(d)).as(d.getUpstreamKey()).isNull();
        }
        assertThat(ReviewGroups.skip(write)).isEqualTo("Only tools that only read can be approved together. Review it "
                + "on its own.");
        assertThat(ReviewGroups.skip(flagged)).contains("Review it on its own");
        assertThat(ReviewGroups.skip(read("OK"))).isNull();
    }
}
