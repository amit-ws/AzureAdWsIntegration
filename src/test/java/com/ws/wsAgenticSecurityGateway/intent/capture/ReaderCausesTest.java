package com.ws.wsAgenticSecurityGateway.intent.capture;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Build order step 19: every recorded capture cause reads as one plain reason, for the person (three reasons, each with
 * its own advice) and for admins (finer). A cause this version doesn't know never reads as the reader being down.
 */
class ReaderCausesTest {

    @Test
    @DisplayName("the person's reason: unavailable, slow or unsure, for every cause the gateway records")
    void forThePerson() {
        assertThat(ReaderCauses.forPerson("model-down")).isEqualTo(ReaderCauses.READER_UNAVAILABLE);
        assertThat(ReaderCauses.forPerson("not-configured")).isEqualTo(ReaderCauses.READER_UNAVAILABLE);
        assertThat(ReaderCauses.forPerson("interrupted")).isEqualTo(ReaderCauses.READER_UNAVAILABLE);
        assertThat(ReaderCauses.forPerson("model-mismatch")).isEqualTo(ReaderCauses.READER_UNAVAILABLE);
        assertThat(ReaderCauses.forPerson("model-error")).isEqualTo(ReaderCauses.READER_UNAVAILABLE);
        assertThat(ReaderCauses.forPerson("timeout")).isEqualTo(ReaderCauses.READER_SLOW);
        assertThat(ReaderCauses.forPerson("unsure")).isEqualTo(ReaderCauses.UNSURE);
        assertThat(ReaderCauses.forPerson("invalid-output")).isEqualTo(ReaderCauses.UNSURE);
        // Build order step 45: the app has no request form in force for what was asked; sending again won't help.
        assertThat(ReaderCauses.forPerson(ReaderCauses.NO_FORM_CAUSE)).isEqualTo(ReaderCauses.NOT_SET_UP);
    }

    @Test
    @DisplayName("a cause this version doesn't know (or none) reads as unsure, the wording every fallback had before")
    void unknownCause() {
        assertThat(ReaderCauses.forPerson("something-new")).isEqualTo(ReaderCauses.UNSURE);
        assertThat(ReaderCauses.forPerson(null)).isEqualTo(ReaderCauses.UNSURE);
        assertThat(ReaderCauses.forPerson("")).isEqualTo(ReaderCauses.UNSURE);
        assertThat(ReaderCauses.reason("something-new")).isEqualTo(ReaderCauses.OTHER);
        assertThat(ReaderCauses.reason(null)).isEqualTo(ReaderCauses.OTHER);
    }

    @Test
    @DisplayName("the admin's reason keeps apart what the person's doesn't: another model, a failure, an answer that "
            + "didn't fit")
    void forAdmins() {
        assertThat(ReaderCauses.reason("model-down").code()).isEqualTo("unavailable");
        assertThat(ReaderCauses.reason("model-mismatch").code()).isEqualTo("wrong-model");
        assertThat(ReaderCauses.reason("model-error").code()).isEqualTo("error");
        assertThat(ReaderCauses.reason("timeout").code()).isEqualTo("slow");
        assertThat(ReaderCauses.reason("invalid-output").code()).isEqualTo("didnt-fit");
        assertThat(ReaderCauses.reason("unsure").code()).isEqualTo("unsure");
        assertThat(ReaderCauses.reason(ReaderCauses.NO_FORM_CAUSE).code()).isEqualTo("no-form");
        assertThat(ReaderCauses.reason(ReaderCauses.NO_FORM_CAUSE).label())
                .isEqualTo("No request form in force at the door");
        assertThat(ReaderCauses.REASONS).extracting(ReaderCauses.Reason::label)
                .doesNotHaveDuplicates().allSatisfy(l -> assertThat(l).doesNotContain("model-").doesNotContain("—"));
    }

    @Test
    @org.junit.jupiter.api.DisplayName("Build order step 74: a message with nothing typed in it, or from an app that "
            + "didn't say what was typed, isn't the reader's doing: its own reasons, kept out of the reader's health")
    void nothingTyped() {
        assertThat(ReaderCauses.forPerson(ReaderCauses.NOTHING_TYPED_CAUSE)).isEqualTo(ReaderCauses.NOTHING_TYPED);
        assertThat(ReaderCauses.forPerson(ReaderCauses.NOT_MARKED_CAUSE)).isEqualTo(ReaderCauses.NOTHING_TYPED);
        assertThat(ReaderCauses.forPerson(ReaderCauses.MARKS_UNREADABLE_CAUSE)).isEqualTo(ReaderCauses.NOTHING_TYPED);
        assertThat(ReaderCauses.reason(ReaderCauses.NOTHING_TYPED_CAUSE).label())
                .isEqualTo("Nothing in the message was typed");
        assertThat(ReaderCauses.reason(ReaderCauses.NOT_MARKED_CAUSE).label())
                .isEqualTo("The app didn't say what was typed");
        assertThat(ReaderCauses.reason(ReaderCauses.MARKS_UNREADABLE_CAUSE))
                .isEqualTo(ReaderCauses.reason(ReaderCauses.NOT_MARKED_CAUSE));
        assertThat(ReaderCauses.NOT_THE_READER).contains(ReaderCauses.NOTHING_TYPED_CAUSE,
                ReaderCauses.NOT_MARKED_CAUSE, ReaderCauses.MARKS_UNREADABLE_CAUSE, ReaderCauses.NO_FORM_CAUSE);
        assertThat(ReaderCauses.unreachable(ReaderCauses.NOT_MARKED_CAUSE)).isFalse();
        assertThat(ReaderCauses.REASONS.get(ReaderCauses.REASONS.size() - 1)).isEqualTo(ReaderCauses.OTHER);
    }

    @Test
    @DisplayName("Build order step 77: a door whose request form can't be used isn't the reader's doing either: the "
            + "person is told the app isn't set up for it, the admin sees why")
    void formUnusable() {
        assertThat(ReaderCauses.forPerson(ReaderCauses.FORM_UNUSABLE_CAUSE)).isEqualTo(ReaderCauses.NOT_SET_UP);
        assertThat(ReaderCauses.reason(ReaderCauses.FORM_UNUSABLE_CAUSE).code()).isEqualTo("form-unusable");
        assertThat(ReaderCauses.reason(ReaderCauses.FORM_UNUSABLE_CAUSE).label())
                .isEqualTo("The door's request form can't be used");
        assertThat(ReaderCauses.NOT_THE_READER).contains(ReaderCauses.FORM_UNUSABLE_CAUSE);
        assertThat(ReaderCauses.unreachable(ReaderCauses.FORM_UNUSABLE_CAUSE)).isFalse();
    }

    @Test
    @DisplayName("Build order step 76: another model file, or one that couldn't be checked, is the reader being "
            + "unavailable for the person and its own reason for admins; it is the reader's doing, and isn't the "
            + "reader being unreachable")
    void modelFile() {
        assertThat(ReaderCauses.forPerson(ReaderCauses.FILE_MISMATCH_CAUSE))
                .isEqualTo(ReaderCauses.READER_UNAVAILABLE);
        assertThat(ReaderCauses.forPerson(ReaderCauses.FILE_UNCHECKED_CAUSE))
                .isEqualTo(ReaderCauses.READER_UNAVAILABLE);
        assertThat(ReaderCauses.reason(ReaderCauses.FILE_MISMATCH_CAUSE).code()).isEqualTo("wrong-file");
        assertThat(ReaderCauses.reason(ReaderCauses.FILE_MISMATCH_CAUSE).label())
                .isEqualTo("The reader ran another model file");
        assertThat(ReaderCauses.reason(ReaderCauses.FILE_UNCHECKED_CAUSE).code()).isEqualTo("file-unchecked");
        assertThat(ReaderCauses.reason(ReaderCauses.FILE_UNCHECKED_CAUSE).label())
                .isEqualTo("The reader's model file couldn't be checked");
        assertThat(ReaderCauses.REASONS).contains(ReaderCauses.reason(ReaderCauses.FILE_MISMATCH_CAUSE),
                ReaderCauses.reason(ReaderCauses.FILE_UNCHECKED_CAUSE));
        assertThat(ReaderCauses.NOT_THE_READER).doesNotContain(ReaderCauses.FILE_MISMATCH_CAUSE,
                ReaderCauses.FILE_UNCHECKED_CAUSE);
        assertThat(ReaderCauses.unreachable(ReaderCauses.FILE_MISMATCH_CAUSE)).isFalse();
        assertThat(ReaderCauses.unreachable(ReaderCauses.FILE_UNCHECKED_CAUSE)).isFalse();
    }

    @Test
    @DisplayName("only a refused connection (or no address) means the reader can't be reached")
    void unreachable() {
        assertThat(ReaderCauses.unreachable("model-down")).isTrue();
        assertThat(ReaderCauses.unreachable("not-configured")).isTrue();
        assertThat(ReaderCauses.unreachable("timeout")).isFalse();
        assertThat(ReaderCauses.unreachable("model-error")).isFalse();
        assertThat(ReaderCauses.unreachable(null)).isFalse();
    }

    @Test
    @DisplayName("the reasons a message can get no request are exactly the ones the person is told about")
    void noRequestReasons() {
        assertThat(ReaderCauses.NO_REQUEST).containsExactly(ReaderCauses.TOO_MANY_MESSAGES, ReaderCauses.CHECKS_OFF,
                ReaderCauses.NOT_SAVED, ReaderCauses.NOTHING_TO_FINISH, ReaderCauses.EARLIER_RUNNING);
        assertThat(ReaderCauses.EARLIER_RUNNING).isEqualTo("earlier-running");
    }
}
