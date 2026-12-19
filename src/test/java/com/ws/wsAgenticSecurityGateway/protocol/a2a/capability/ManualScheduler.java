package com.ws.wsAgenticSecurityGateway.protocol.a2a.capability;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.AbstractExecutorService;
import java.util.concurrent.Callable;
import java.util.concurrent.Delayed;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;

/**
 * A scheduler for tests that runs nothing by itself: it keeps what was scheduled, with its wait, and runs a task only
 * when the test asks. Cancelled tasks never run.
 */
public final class ManualScheduler extends AbstractExecutorService implements ScheduledExecutorService {

    /** One scheduled task: what runs, after how long, and whether it was cancelled or ran. */
    public static final class Task implements ScheduledFuture<Object> {
        final Runnable work;
        public final long delayMs;
        private volatile boolean cancelled;
        private volatile boolean done;

        Task(Runnable work, long delayMs) {
            this.work = work;
            this.delayMs = delayMs;
        }

        void run() {
            if (cancelled || done) {
                return;
            }
            try {
                work.run();
            } finally {
                done = true;
            }
        }

        @Override
        public long getDelay(TimeUnit unit) {
            return unit.convert(delayMs, TimeUnit.MILLISECONDS);
        }

        @Override
        public int compareTo(Delayed o) {
            return Long.compare(getDelay(TimeUnit.MILLISECONDS), o.getDelay(TimeUnit.MILLISECONDS));
        }

        @Override
        public boolean cancel(boolean mayInterrupt) {
            if (done) {
                return false;
            }
            cancelled = true;
            return true;
        }

        @Override
        public boolean isCancelled() {
            return cancelled;
        }

        @Override
        public boolean isDone() {
            return done || cancelled;
        }

        @Override
        public Object get() {
            return null;
        }

        @Override
        public Object get(long timeout, TimeUnit unit) {
            return null;
        }
    }

    private final List<Task> tasks = new ArrayList<>();
    private volatile boolean shut;

    /** Every task scheduled so far, in order, cancelled ones included. */
    public synchronized List<Task> tasks() {
        return List.copyOf(tasks);
    }

    /** The tasks that would still run. */
    public synchronized List<Task> waiting() {
        return tasks.stream().filter(t -> !t.isDone()).toList();
    }

    /** Runs the oldest task that would still run; false when there is none. */
    public boolean runNext() {
        Task next;
        synchronized (this) {
            next = tasks.stream().filter(t -> !t.isDone()).findFirst().orElse(null);
        }
        if (next == null) {
            return false;
        }
        next.run();
        return true;
    }

    @Override
    public synchronized ScheduledFuture<?> schedule(Runnable command, long delay, TimeUnit unit) {
        if (shut) {
            throw new RejectedExecutionException("stopped");
        }
        Task t = new Task(command, unit.toMillis(delay));
        tasks.add(t);
        return t;
    }

    @Override
    public <V> ScheduledFuture<V> schedule(Callable<V> callable, long delay, TimeUnit unit) {
        throw new UnsupportedOperationException();
    }

    @Override
    public ScheduledFuture<?> scheduleAtFixedRate(Runnable command, long initialDelay, long period, TimeUnit unit) {
        throw new UnsupportedOperationException();
    }

    @Override
    public ScheduledFuture<?> scheduleWithFixedDelay(Runnable command, long initialDelay, long delay, TimeUnit unit) {
        throw new UnsupportedOperationException();
    }

    @Override
    public void shutdown() {
        shut = true;
    }

    @Override
    public List<Runnable> shutdownNow() {
        shut = true;
        return List.of();
    }

    @Override
    public boolean isShutdown() {
        return shut;
    }

    @Override
    public boolean isTerminated() {
        return shut;
    }

    @Override
    public boolean awaitTermination(long timeout, TimeUnit unit) {
        return true;
    }

    @Override
    public void execute(Runnable command) {
        schedule(command, 0, TimeUnit.MILLISECONDS);
    }
}
