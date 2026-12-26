package com.ws.wsAgenticSecurityGateway.intent.pack;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.UUID;

/**
 * The plans and request forms of a config pack on the class path, for tests (build order step 114): every item of the
 * pack as if an admin had approved them all, worked out exactly as a door's plans are.
 */
public final class TestPlans {

    private TestPlans() {
    }

    /** A pack's plans, from a file on the class path. */
    public static DoorPlans of(String resource) {
        return ofJson(text(resource));
    }

    /** A pack's plans, from its text. */
    public static DoorPlans ofJson(String json) {
        PackFile p = PackFile.read(json);
        List<PackStore.ItemView> items = p.items().stream().map(i -> new PackStore.ItemView(
                IntentPackItemEntity.builder().id(UUID.randomUUID()).section(i.section().name()).itemKey(i.key())
                        .title(i.title()).body(i.body().toString()).build(), i.section(), PackStore.State.IN_FORCE,
                null, null, false, null, List.of(), List.of(), null, null, null, List.of())).toList();
        return PackStore.plansOf(new PackStore.DoorPack("door", "pack", 1, items));
    }

    /** The text of a file on the class path. */
    public static String text(String resource) {
        try (InputStream in = TestPlans.class.getClassLoader().getResourceAsStream(resource)) {
            if (in == null) {
                throw new IllegalArgumentException("No pack at " + resource);
            }
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }
}
