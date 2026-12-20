package com.ws.wsAgenticSecurityGateway.intent.limit;

import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.pack.PackStore;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.time.Instant;
import java.util.function.BiFunction;
import java.util.function.Supplier;

/**
 * The one source of a door's request limits (build order step 62): the limits an admin approved in the config pack of
 * the door a request came through, never above the gateway's own, and the gateway's own for every limit the pack
 * doesn't set. The facts of every step, the request's lifetime when it is made, the request reader and every screen's
 * counts read them here, as they are in force now.
 *
 * <p>Never throws: when the pack can't be read, the door has the gateway's own limits, and a warning says so at most
 * once a minute.
 */
@Slf4j
@Component
public class RequestLimits {

    private final BiFunction<String, String, DoorLimits> source;
    private final Supplier<DoorLimits> gatewayOwn;
    private final Supplier<String> defaultDoor;
    private volatile Instant lastWarn = Instant.EPOCH;

    @Autowired
    public RequestLimits(PackStore packs, IntentProperties properties) {
        this((tenant, door) -> DoorLimits.of(properties, packs.limits(tenant, door)),
                () -> DoorLimits.gateway(properties), properties::getFrontDoorAzp);
    }

    private RequestLimits(BiFunction<String, String, DoorLimits> source, Supplier<DoorLimits> gatewayOwn,
                          Supplier<String> defaultDoor) {
        this.source = source;
        this.gatewayOwn = gatewayOwn;
        this.defaultDoor = defaultDoor;
    }

    /** Every door has the gateway's own limits: what the checks used before doors had limits of their own. */
    public static RequestLimits gateway(IntentProperties properties) {
        return new RequestLimits((tenant, door) -> DoorLimits.gateway(properties),
                () -> DoorLimits.gateway(properties), () -> null);
    }

    /** For tests: limits from anywhere, by tenant and door, with the gateway's own when a door gives none. */
    public static RequestLimits from(BiFunction<String, String, DoorLimits> source, IntentProperties properties) {
        return new RequestLimits(source, () -> DoorLimits.gateway(properties), () -> null);
    }

    /** The limits of the app a person signed in to: its door, or the default door when the sign-in names no app. */
    public DoorLimits forApp(String tenant, String app) {
        return forDoor(tenant, app != null && !app.isBlank() ? app : defaultDoor.get());
    }

    /** The limits of a door; the gateway's own for no door, or when its pack can't be read. */
    public DoorLimits forDoor(String tenant, String door) {
        if (tenant == null || tenant.isBlank() || door == null || door.isBlank()) {
            return gatewayOwn.get();
        }
        try {
            DoorLimits l = source.apply(tenant, door);
            return l != null ? l : gatewayOwn.get();
        } catch (RuntimeException e) {
            Instant now = Instant.now();
            if (Duration.between(lastWarn, now).toSeconds() >= 60) {
                lastWarn = now;
                log.warn("Request limits: a door's limits couldn't be read ({}); the gateway's own apply",
                        e.getClass().getSimpleName());
            }
            return gatewayOwn.get();
        }
    }
}
