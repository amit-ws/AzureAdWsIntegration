package com.ws.wsAgenticSecurityGateway.intent.wording;

import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.door.DoorRegistry;
import com.ws.wsAgenticSecurityGateway.intent.pack.PackStore;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.time.Instant;
import java.util.function.BiFunction;
import java.util.function.Supplier;

/**
 * The one source of the words people read about a step (build order step 52): the words of the door a request came
 * through, from that door's config pack (its WORDING items in force), over the gateway's neutral defaults. The facts,
 * the person's step list, holds and their cards all word their sentences through it.
 *
 * <p>Never throws: when the pack can't be read, the door reads the neutral defaults, and a warning says so at most
 * once a minute.
 */
@Slf4j
@Component
public class WordingRenderer {

    /** Words for no door, or a door with nothing of its own: the neutral defaults. */
    public static final WordingRenderer NEUTRAL = new WordingRenderer((tenant, door) -> Wording.NEUTRAL);

    private final BiFunction<String, String, Wording> source;
    private final Supplier<String> defaultDoor;
    private final boolean everyDoor;
    private volatile Instant lastWarn = Instant.EPOCH;

    @Autowired
    public WordingRenderer(PackStore packs, IntentProperties properties, DoorRegistry doors) {
        this((tenant, door) -> packs.wording(tenant, door).named(nameOf(doors, tenant, door)),
                properties::getFrontDoorAzp, false);
    }

    /**
     * A door's display name, which its sentences use instead of a fixed word (build order step 53); null when the door
     * isn't known or can't be read (its sentences then say "the app").
     */
    static String nameOf(DoorRegistry doors, String tenant, String door) {
        try {
            return doors.nameOf(tenant, door).orElse(null);
        } catch (RuntimeException e) {
            return null;
        }
    }

    /** For tests: words from anywhere, by tenant and door; no default door. */
    public WordingRenderer(BiFunction<String, String, Wording> source) {
        this(source, () -> null, false);
    }

    private WordingRenderer(BiFunction<String, String, Wording> source, Supplier<String> defaultDoor,
                            boolean everyDoor) {
        this.source = source;
        this.defaultDoor = defaultDoor;
        this.everyDoor = everyDoor;
    }

    /** Every door, and no door, reads these words (tests that word everything as one business does). */
    public static WordingRenderer always(Wording wording) {
        return new WordingRenderer((tenant, door) -> wording, () -> null, true);
    }

    /**
     * The words of the app a person signed in to: its door, or the default door (the console) when the sign-in names
     * no app.
     *
     * @param tenant the tenant
     * @param app    the app the person signed in to, or null for the default door's
     */
    public Wording forApp(String tenant, String app) {
        return forDoor(tenant, app != null && !app.isBlank() ? app : defaultDoor.get());
    }

    /**
     * The words of a door.
     *
     * @param tenant the tenant
     * @param door   the door a request came through (the app the person typed in), or null for none
     */
    public Wording forDoor(String tenant, String door) {
        if (!everyDoor && (door == null || door.isBlank())) {
            return Wording.NEUTRAL;
        }
        try {
            Wording w = source.apply(tenant, door);
            return w != null ? w : Wording.NEUTRAL;
        } catch (RuntimeException e) {
            Instant now = Instant.now();
            if (Duration.between(lastWarn, now).toSeconds() >= 60) {
                lastWarn = now;
                log.warn("Wording: the words of a door couldn't be read ({}); its neutral words are used",
                        e.getClass().getSimpleName());
            }
            return Wording.NEUTRAL;
        }
    }
}
