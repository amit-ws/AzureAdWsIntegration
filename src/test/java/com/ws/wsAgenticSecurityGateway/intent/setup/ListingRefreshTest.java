package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.ToolListingChangedEvent;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.context.ApplicationEventPublisher;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;

/** Build order step 41: the doors are told at most once a second that tool listings may have changed. */
class ListingRefreshTest {

    private final ApplicationEventPublisher events = mock(ApplicationEventPublisher.class);
    private final ListingRefresh refresh = new ListingRefresh(events);

    @Test
    @DisplayName("nothing noted: nothing told; many changes in a row: told once, with the first reason")
    void coalesces() {
        refresh.flush();
        verify(events, never()).publishEvent(any(Object.class));
        refresh.changed("labels changed");
        refresh.changed("a tool's answers match its output shape");
        refresh.changed(null);
        refresh.flush();
        ArgumentCaptor<Object> told = ArgumentCaptor.forClass(Object.class);
        verify(events, times(1)).publishEvent(told.capture());
        assertThat(told.getValue()).isEqualTo(new ToolListingChangedEvent("labels changed", null));
        refresh.flush();
        verify(events, times(1)).publishEvent(any(Object.class));
    }

    @Test
    @DisplayName("a listener that fails never stops later changes from being told")
    void failureContained() {
        doThrow(new IllegalStateException("door down")).when(events).publishEvent(any(Object.class));
        refresh.changed("labels changed");
        refresh.flush();
        refresh.changed(null);
        refresh.flush();
        ArgumentCaptor<Object> told = ArgumentCaptor.forClass(Object.class);
        verify(events, times(2)).publishEvent(told.capture());
        assertThat(told.getValue()).isEqualTo(new ToolListingChangedEvent("listing changed", null));
    }
}
