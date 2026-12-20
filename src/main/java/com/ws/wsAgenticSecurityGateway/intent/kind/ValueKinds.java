package com.ws.wsAgenticSecurityGateway.intent.kind;

import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.door.DoorRegistry;
import com.ws.wsAgenticSecurityGateway.intent.pack.PackStore;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.core.env.Environment;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.util.function.BiFunction;
import java.util.function.Supplier;

/**
 * The one source of the kinds of value a door reads (build order step 61): the kinds of the door a request came
 * through, from that door's config pack (the request forms and kinds an admin approved), in the door's time zone. The
 * request reader, the facts of every step, the person's step list and the re-typed value of an approval all compare
 * values through it.
 *
 * <p>Never throws: when the pack can't be read, the door has no kinds (values then compare only when written the
 * same), and a warning says so at most once a minute.
 */
@Slf4j
@Component
public class ValueKinds {

    /** No door has kinds. */
    public static final ValueKinds NONE = new ValueKinds((tenant, door) -> DoorKinds.NONE);

    private final BiFunction<String, String, DoorKinds> source;
    private final Supplier<String> defaultDoor;
    private volatile Instant lastWarn = Instant.EPOCH;

    @Autowired
    public ValueKinds(PackStore packs, IntentProperties properties, DoorRegistry doors) {
        this((tenant, door) -> packs.kinds(tenant, door).inZone(zoneOf(doors, tenant, door)),
                properties::getFrontDoorAzp);
    }

    /** The setting that once held the one shape of what a request is about, before doors had kinds. */
    static final String RETIRED_TARGET_SHAPE = "ws.gateway.intent.capture.target-pattern";

    /**
     * Says once, at start, that the old one-shape setting is set but no longer read: what a request is about is now
     * read as the kind the door's config pack names, so a deployment that still sets it learns where it went.
     */
    @Autowired(required = false)
    void noteRetiredSettings(Environment environment) {
        if (environment != null && environment.containsProperty(RETIRED_TARGET_SHAPE)) {
            log.warn("The setting {} is no longer read: each door reads what a request is about as the kind of value "
                    + "its config pack names", RETIRED_TARGET_SHAPE);
        }
    }

    /** For tests: kinds from anywhere, by tenant and door; no default door. */
    public ValueKinds(BiFunction<String, String, DoorKinds> source) {
        this(source, () -> null);
    }

    private ValueKinds(BiFunction<String, String, DoorKinds> source, Supplier<String> defaultDoor) {
        this.source = source;
        this.defaultDoor = defaultDoor;
    }

    /** Every door, and no door, has these kinds (tests that read every request as one business does). */
    public static ValueKinds always(DoorKinds kinds) {
        return new ValueKinds((tenant, door) -> kinds);
    }

    /** A door's time zone, or UTC when it has none or it can't be read. */
    static ZoneId zoneOf(DoorRegistry doors, String tenant, String door) {
        try {
            return doors.zoneOf(tenant, door);
        } catch (RuntimeException e) {
            return java.time.ZoneOffset.UTC;
        }
    }

    /**
     * The kinds of the app a person signed in to: its door, or the default door (the console) when the sign-in names
     * no app.
     */
    public DoorKinds forApp(String tenant, String app) {
        return forDoor(tenant, app != null && !app.isBlank() ? app : defaultDoor.get());
    }

    /** The kinds of a door: none for no door. */
    public DoorKinds forDoor(String tenant, String door) {
        try {
            DoorKinds k = source.apply(tenant, door);
            return k != null ? k : DoorKinds.NONE;
        } catch (RuntimeException e) {
            Instant now = Instant.now();
            if (Duration.between(lastWarn, now).toSeconds() >= 60) {
                lastWarn = now;
                log.warn("Kinds of value: a door's kinds couldn't be read ({}); its values compare only when written "
                        + "the same", e.getClass().getSimpleName());
            }
            return DoorKinds.NONE;
        }
    }
}
