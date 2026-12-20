package com.ws.wsAgenticSecurityGateway.intent.pack;

import lombok.extern.slf4j.Slf4j;
import org.springframework.core.io.Resource;
import org.springframework.core.io.support.PathMatchingResourcePatternResolver;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * The config packs shipped with the gateway (build order step 45): every {@code intent/packs/<name>/pack.json} on the
 * class path, read and checked once at startup. A mistake in any of them stops the gateway from starting, with the
 * file and the mistake named, so a broken pack can never be offered to an admin.
 */
@Slf4j
@Component
public class PackFiles {

    static final String PATTERN = "classpath*:intent/packs/*/pack.json";

    private final Map<String, PackFile> byName;

    public PackFiles() {
        this(load(PATTERN));
    }

    /** For tests: these packs, in this order. */
    public PackFiles(List<PackFile> packs) {
        Map<String, PackFile> m = new LinkedHashMap<>();
        for (PackFile p : packs) {
            if (m.putIfAbsent(p.name(), p) != null) {
                throw new IllegalStateException("Two shipped config packs are named \"" + p.name() + "\".");
            }
        }
        this.byName = Collections.unmodifiableMap(m);
    }

    /** The shipped pack with this name. */
    public Optional<PackFile> find(String name) {
        return name == null ? Optional.empty() : Optional.ofNullable(byName.get(name));
    }

    /** Every shipped pack, by name. */
    public List<PackFile> all() {
        return List.copyOf(byName.values());
    }

    static List<PackFile> load(String pattern) {
        Resource[] found;
        try {
            found = new PathMatchingResourcePatternResolver().getResources(pattern);
        } catch (IOException e) {
            throw new IllegalStateException("The shipped config packs couldn't be listed: " + e.getMessage(), e);
        }
        List<Resource> sorted = new ArrayList<>(List.of(found));
        sorted.sort(Comparator.comparing(PackFiles::folder));
        List<PackFile> out = new ArrayList<>();
        for (Resource r : sorted) {
            String folder = folder(r);
            String json;
            try (InputStream in = r.getInputStream()) {
                json = new String(in.readAllBytes(), StandardCharsets.UTF_8);
            } catch (IOException e) {
                throw new IllegalStateException("The shipped config pack in \"" + folder + "\" couldn't be read: "
                        + e.getMessage(), e);
            }
            PackFile p;
            try {
                p = PackFile.read(json);
            } catch (IllegalArgumentException e) {
                throw new IllegalStateException("The shipped config pack in \"" + folder + "\" is refused: "
                        + e.getMessage(), e);
            }
            if (!p.name().equals(folder)) {
                throw new IllegalStateException("The shipped config pack in \"" + folder + "\" is named \"" + p.name()
                        + "\": a pack's folder must carry its name.");
            }
            out.add(p);
            log.info("Config pack \"{}\" version {} is shipped ({} items)", p.name(), p.packVersion(),
                    p.items().size());
        }
        return out;
    }

    /** The folder a pack file sits in, from its URL (the part before "/pack.json"). */
    static String folder(Resource r) {
        String url;
        try {
            url = r.getURL().toString();
        } catch (IOException e) {
            url = String.valueOf(r.getDescription());
        }
        int end = url.lastIndexOf("/pack.json");
        String before = end < 0 ? url : url.substring(0, end);
        return before.substring(before.lastIndexOf('/') + 1);
    }
}
