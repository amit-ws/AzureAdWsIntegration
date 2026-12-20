package com.ws.wsAgenticSecurityGateway.pdp.service;

import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationRequest;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Works out, for a policy test run, the values a person's request gives a step (engine plan M6): the request is read as
 * the app it comes through reads a person's message, and the test step is checked against it as the request's first
 * step. Nothing is stored, reserved or counted, and the reader's health isn't told about it. The policy package asks
 * through this, so it needs no import of the code that works the values out.
 */
public interface SampleRequestValues {

    /**
     * @param tenant the admin's tenant
     * @param words  the person's request, as they would type it
     * @param door   the app it comes through (its sign-in client id), or null for none
     * @param step   the test step: its agent, action, target, inputs and delegation chain
     * @return what the request gave the step; never null
     */
    Sample sample(String tenant, String words, String door, PolicyEvaluationRequest step);

    /**
     * What a person's request gave a test step.
     *
     * @param values   the values to add to the step, by name (empty when none could be worked out)
     * @param summary  the request as it was read, in the same plain pieces every screen words a request from (never
     *                 the person's words); empty when it couldn't be read
     * @param appState the app's intent setting, in plain words (for example "On")
     * @param applies  whether that setting decides steps with these values (On), as opposed to watching them only or
     *                 not reading requests at all
     * @param note     a plain note on the reading, such as why the safe defaults were used; null when none
     */
    record Sample(Map<String, Object> values, Map<String, Object> summary, String appState, boolean applies,
                  String note) {

        public Sample {
            values = values == null ? Map.of() : Collections.unmodifiableMap(new LinkedHashMap<>(values));
            summary = summary == null ? Map.of() : Collections.unmodifiableMap(new LinkedHashMap<>(summary));
        }
    }
}
