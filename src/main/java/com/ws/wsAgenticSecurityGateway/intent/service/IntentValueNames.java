package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.intent.model.IntentFacts;
import com.ws.wsAgenticSecurityGateway.pdp.service.PolicyValueNames;
import com.ws.wsAgenticSecurityGateway.pdp.service.PolicyValueType;
import org.springframework.stereotype.Component;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * The intent values a policy may read: the facts the gateway works out for each step of a person's request, with each
 * one's kind and meaning from {@link IntentValueCatalog}. Every name starting with "intent" is kept for them.
 */
@Component
public class IntentValueNames implements PolicyValueNames {

    private static final Map<String, PolicyValueType> TYPES = types(IntentValueCatalog.entries());
    private static final List<Info> INFO = IntentValueCatalog.entries().stream()
            .map(e -> new Info(e.name(), e.kind(), e.words(), e.meaning())).toList();

    @Override
    public Set<String> names() {
        return IntentFacts.names();
    }

    @Override
    public Map<String, PolicyValueType> types() {
        return TYPES;
    }

    @Override
    public boolean reserves(String name) {
        return IntentFacts.isReserved(name);
    }

    @Override
    public List<Info> describe() {
        return INFO;
    }

    @Override
    public String howTo() {
        return IntentValueCatalog.HOW_TO;
    }

    /** A value's kind from the catalog: a yes/no, a count (never below 0), one of fixed words, or free text. */
    static Map<String, PolicyValueType> types(List<IntentValueCatalog.Entry> entries) {
        Map<String, PolicyValueType> m = new LinkedHashMap<>();
        for (IntentValueCatalog.Entry e : entries) {
            m.put(e.name(), switch (e.kind()) {
                case IntentValueCatalog.YES_NO -> PolicyValueType.YES_NO;
                case IntentValueCatalog.NUMBER -> PolicyValueType.number(0L, null);
                default -> e.words().isEmpty() ? PolicyValueType.TEXT : PolicyValueType.words(e.words());
            });
        }
        return Map.copyOf(m);
    }
}
