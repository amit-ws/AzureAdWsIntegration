package com.ws.wsAgenticSecurityGateway.pdp.service;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Names of values the gateway works out from the person's request and adds to a step, read in policies as
 * context.&lt;name&gt; (engine plan M1, item 7). The save check accepts them and checks each comparison against the
 * value's kind (engine plan M6); a policy that reads them decides only while they are worked out, and a test run shows
 * them only with a person's request. A source of such values declares them here, so the policy package needs no import
 * of the code that works them out.
 */
public interface PolicyValueNames {

    /** The names, without the "context." prefix. */
    Set<String> names();

    /** Each value's kind, for the save check. A name without one is read without that check. */
    default Map<String, PolicyValueType> types() {
        return Map.of();
    }

    /**
     * Whether a custom attribute may not take this name: these values use it, or may in time (a source can keep a whole
     * family of names, like every name with its prefix).
     */
    default boolean reserves(String name) {
        return name != null && names().contains(name);
    }

    /** The values as admins read them, in the order they read them. */
    default List<Info> describe() {
        return List.of();
    }

    /** How these values are written and when they are there, in plain words; null when nothing needs saying. */
    default String howTo() {
        return null;
    }

    /** One value: its name, its kind (yes/no, number or text), its fixed words (or none) and its meaning. */
    record Info(String name, String kind, List<String> words, String meaning) {

        public Info {
            words = words == null ? List.of() : List.copyOf(words);
        }

        public Map<String, Object> toMap() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("name", name);
            m.put("writeAs", "context." + name);
            m.put("kind", kind);
            m.put("words", words);
            m.put("meaning", meaning);
            return m;
        }
    }
}
