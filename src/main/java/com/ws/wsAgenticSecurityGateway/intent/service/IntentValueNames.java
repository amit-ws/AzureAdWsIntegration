package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.intent.model.IntentFacts;
import com.ws.wsAgenticSecurityGateway.pdp.service.PolicyValueNames;
import org.springframework.stereotype.Component;

import java.util.Set;

/** The intent values a policy may read: the facts the gateway works out for each step of a person's request. */
@Component
public class IntentValueNames implements PolicyValueNames {

    @Override
    public Set<String> names() {
        return IntentFacts.names();
    }
}
