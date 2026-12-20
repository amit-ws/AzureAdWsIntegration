package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.ToolListingChangedEvent;
import lombok.extern.slf4j.Slf4j;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import java.util.concurrent.atomic.AtomicReference;

/**
 * Tells the doors, at most once a second, that what agents should be shown for some tool may have changed (engine
 * plan, build order step 41): after a label was approved, changed or flagged, or a tool's answers started or stopped
 * matching its output shape. Many changes in a row (the label upkeep going through every label) are told once, off
 * the thread that made them.
 */
@Slf4j
@Component
public class ListingRefresh {

    private final ApplicationEventPublisher events;
    private final AtomicReference<String> pending = new AtomicReference<>();

    public ListingRefresh(ApplicationEventPublisher events) {
        this.events = events;
    }

    /** Notes that some tool's listing may have changed, and why (for the log). Never throws and never waits. */
    public void changed(String why) {
        pending.compareAndSet(null, why == null ? "listing changed" : why);
    }

    /** Tells the doors once about everything noted since the last time. */
    @Scheduled(fixedDelayString = "${ws.gateway.intent.listing-refresh-ms:1000}")
    public void flush() {
        String why = pending.getAndSet(null);
        if (why == null) {
            return;
        }
        try {
            events.publishEvent(new ToolListingChangedEvent(why, null));
        } catch (RuntimeException e) {
            log.warn("The tool listings couldn't be worked out again ({}); they will be on the next change",
                    e.getClass().getSimpleName());
        }
    }
}
