package com.ws.wsAgenticSecurityGateway.intent.run;

import com.ws.wsAgenticSecurityGateway.orchestration.model.RequestAttributeKeys;
import com.ws.wsAgenticSecurityGateway.orchestration.model.RequestAttributes;
import com.ws.wsAgenticSecurityGateway.sts.model.ActChain;
import com.ws.wsAgenticSecurityGateway.sts.model.Principal;

import java.util.Map;
import java.util.function.Predicate;

/**
 * Whether a call is the console's own call for a signed-in person (the front door), shared by the front door's task
 * binding and the run lookup (M0b). Only such a call may carry the person's words, and only its turn id names a run.
 */
public final class FrontDoorTokens {

    static final String HUMAN_DELEGATED = "HUMAN_DELEGATED";

    private FrontDoorTokens() {
    }

    /**
     * Null when this call is the console's own sign-in; otherwise why it isn't (for the log; never the person's words
     * or a token value).
     *
     * @param attrs          the call's attributes, as the door set them
     * @param actChain       the call's delegation chain (root first)
     * @param frontDoorAzp   the console's client id
     * @param gatewayIssuer  whether an issuer is the gateway's own token service
     */
    public static String whyNot(RequestAttributes attrs, ActChain actChain, String frontDoorAzp,
                                Predicate<String> gatewayIssuer) {
        String why = whyNotToken(attrs, frontDoorAzp, gatewayIssuer);
        if (why != null) {
            return why;
        }
        String sub = str(attrs.get(RequestAttributeKeys.JWT_SUBJECT));
        Principal root = actChain != null ? actChain.root() : null;
        if (root == null || root.type() != Principal.PrincipalType.HUMAN || !root.verified() || !sub.equals(root.id())) {
            return "the chain's root isn't the verified signed-in person";
        }
        return null;
    }

    /**
     * As {@link #whyNot}, from the token alone (before the call's delegation chain is built): the run lookup uses it to
     * tell the console's call for a person's message from any other call. Null when the token is the console's own
     * sign-in for a person.
     */
    public static String whyNotToken(RequestAttributes attrs, String frontDoorAzp, Predicate<String> gatewayIssuer) {
        if (attrs == null) {
            return "no request attributes";
        }
        String iss = str(attrs.get(RequestAttributeKeys.IDP_ISSUER));
        if (iss == null) {
            return "no token issuer";
        }
        if (gatewayIssuer != null && gatewayIssuer.test(iss)) {
            return "a token the gateway issued to an agent";
        }
        if (!(attrs.get(RequestAttributeKeys.RAW_JWT_CLAIMS) instanceof Map<?, ?> raw)) {
            return "no token claims";
        }
        if (frontDoorAzp == null || !frontDoorAzp.equals(raw.get("azp"))) {
            return "not the front door's client";
        }
        if (!HUMAN_DELEGATED.equals(attrs.get(RequestAttributeKeys.TOKEN_TYPE))) {
            return "not a person's sign-in";
        }
        String sub = str(attrs.get(RequestAttributeKeys.JWT_SUBJECT));
        if (sub == null) {
            return "no person id on the token";
        }
        for (String claim : new String[]{"act_chain", "act", "task_ref", "run_id"}) {
            if (raw.containsKey(claim)) {
                return "the token carries '" + claim + "'";
            }
        }
        return null;
    }

    private static String str(Object value) {
        return value instanceof String s && !s.isBlank() ? s : null;
    }
}
