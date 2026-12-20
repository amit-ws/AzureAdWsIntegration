package com.ws.wsAgenticSecurityGateway.intent.capture;

import org.junit.jupiter.api.Test;

import java.util.concurrent.CompletableFuture;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The one local model, shared by reading requests and background questions (build order step 42): reading always
 * comes first.
 */
class LocalModelSlotTest {

    @Test
    void aRequestBeingReadCancelsTheBackgroundQuestionAtOnce() {
        LocalModelSlot slot = new LocalModelSlot();
        CompletableFuture<String> call = new CompletableFuture<>();
        assertThat(slot.background(call)).isTrue();

        try (LocalModelSlot.Lease ignored = slot.reading()) {
            assertThat(call.isCancelled()).isTrue();
            assertThat(slot.quiet(0)).as("not while a request is read").isFalse();
        }
        assertThat(slot.yielded()).isEqualTo(1);
    }

    @Test
    void noBackgroundQuestionStartsWhileARequestIsReadOrJustWas() {
        LocalModelSlot slot = new LocalModelSlot();
        CompletableFuture<String> call = new CompletableFuture<>();
        try (LocalModelSlot.Lease ignored = slot.reading()) {
            assertThat(slot.background(call)).isFalse();
            assertThat(call.isCancelled()).isTrue();
        }
        assertThat(slot.quiet(60_000_000_000L)).as("read a moment ago").isFalse();
        assertThat(slot.quiet(0)).isTrue();
    }

    @Test
    void aFinishedBackgroundQuestionIsNoLongerCancelled() {
        LocalModelSlot slot = new LocalModelSlot();
        CompletableFuture<String> call = new CompletableFuture<>();
        slot.background(call);
        call.complete("done");
        slot.backgroundDone(call);

        try (LocalModelSlot.Lease ignored = slot.reading()) {
            assertThat(call.isCancelled()).isFalse();
        }
        assertThat(slot.yielded()).isZero();
    }
}
