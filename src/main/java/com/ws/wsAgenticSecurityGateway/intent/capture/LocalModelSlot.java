package com.ws.wsAgenticSecurityGateway.intent.capture;

import org.springframework.stereotype.Component;

import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;

/**
 * The one local model, shared by reading people's requests and by the background questions about drafts' blanks
 * (build order step 42). Reading a request always comes first: a background question starts only when no request is
 * being read and none was read for a quiet while, and a request that starts while one runs cancels it at once.
 * Cancelling the call frees the model server's single slot (measured on llama-server: a request read after a cancel
 * took 0.6 s, against 15 s queued behind the question), so a large sync may leave blanks unasked, never a person
 * waiting.
 */
@Component
public class LocalModelSlot {

    /** Ends a hold on the model; never throws. */
    public interface Lease extends AutoCloseable {
        Lease NONE = () -> {
        };

        @Override
        void close();
    }

    private final AtomicInteger reading = new AtomicInteger();
    private final AtomicLong lastReadEnd = new AtomicLong(System.nanoTime());
    private final AtomicReference<Future<?>> background = new AtomicReference<>();
    private final AtomicLong yielded = new AtomicLong();

    /** A request is being read: it has the model; a background question in flight is cancelled. */
    public Lease reading() {
        reading.incrementAndGet();
        Future<?> b = background.get();
        if (b != null && b.cancel(true)) {
            yielded.incrementAndGet();
        }
        return () -> {
            lastReadEnd.set(System.nanoTime());
            reading.decrementAndGet();
        };
    }

    /** Whether a background question may start: no request being read, and none for this long. */
    public boolean quiet(long quietNanos) {
        return reading.get() == 0 && System.nanoTime() - lastReadEnd.get() >= quietNanos;
    }

    /**
     * Registers a background question's call, so a request read from now on cancels it. False when a request started
     * meanwhile: the call is cancelled then, and the caller stops.
     */
    public boolean background(Future<?> call) {
        if (!background.compareAndSet(null, call)) {
            // Another background question has the model (build order step 77: a form's quality is measured in this
            // lane too): this one waits its turn rather than queue behind it, where a request couldn't cancel it.
            call.cancel(true);
            return false;
        }
        if (reading.get() > 0) {
            if (call.cancel(true)) {
                yielded.incrementAndGet();
            }
            background.compareAndSet(call, null);
            return false;
        }
        return true;
    }

    /** The background question ended, however it ended. */
    public void backgroundDone(Future<?> call) {
        background.compareAndSet(call, null);
    }

    /** How many background questions gave way to a request since the gateway started. */
    public long yielded() {
        return yielded.get();
    }
}
