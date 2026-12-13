package com.ws.wsAgenticSecurityGateway.audit.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.ws.wsAgenticSecurityGateway.common.crypto.KnownSecrets;

import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Replaces every known tool-server credential in an audit record before it is fitted and saved: every text field,
 * every JSON field (string values and member names) and every list of texts (the agent's roles), whatever the record's
 * source, since an agent can repeat a tool's reply. Fields are found by type, so a field added later is covered too.
 * A record holding no known value is left untouched.
 */
final class AuditMasking {

    private static final Map<Class<?>, List<Field>> FIELDS = new ConcurrentHashMap<>();

    private AuditMasking() {
    }

    static void mask(Object record) {
        if (record == null || !KnownSecrets.holdsAny()) {
            return;
        }
        for (Field field : FIELDS.computeIfAbsent(record.getClass(), AuditMasking::fieldsOf)) {
            try {
                Object value = field.get(record);
                if (value instanceof String text) {
                    String masked = KnownSecrets.mask(text);
                    if (masked != text) {
                        field.set(record, masked);
                    }
                } else if (value instanceof JsonNode node) {
                    JsonNode masked = KnownSecrets.maskTree(node);
                    if (masked != node) {
                        field.set(record, masked);
                    }
                } else if (value instanceof List<?> list) {
                    List<Object> copy = null;
                    for (int i = 0; i < list.size(); i++) {
                        Object item = list.get(i);
                        Object masked = item instanceof String s ? KnownSecrets.mask(s) : item;
                        if (masked != item && copy == null) {
                            copy = new ArrayList<>(list.subList(0, i));
                        }
                        if (copy != null) {
                            copy.add(masked);
                        }
                    }
                    if (copy != null) {
                        field.set(record, copy);
                    }
                }
            } catch (IllegalAccessException e) {
                throw new IllegalStateException("An audit field couldn't be read for masking", e);
            }
        }
    }

    private static List<Field> fieldsOf(Class<?> type) {
        List<Field> out = new ArrayList<>();
        for (Class<?> c = type; c != null && c != Object.class; c = c.getSuperclass()) {
            for (Field f : c.getDeclaredFields()) {
                int mods = f.getModifiers();
                if (Modifier.isStatic(mods) || Modifier.isFinal(mods)) {
                    continue;
                }
                if (f.getType() == String.class || JsonNode.class.isAssignableFrom(f.getType()) || f.getType() == List.class) {
                    f.setAccessible(true);
                    out.add(f);
                }
            }
        }
        return List.copyOf(out);
    }
}
