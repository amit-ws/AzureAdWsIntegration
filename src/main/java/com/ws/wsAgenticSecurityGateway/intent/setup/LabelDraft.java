package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.ws.wsAgenticSecurityGateway.intent.model.LabelRiskTier;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolEffect;

import java.util.List;
import java.util.Set;

/**
 * What the label drafter proposes for one version of one tool or skill (build order step 36): the label's content, how
 * sure the drafter is, every signal behind it and what a person still has to answer. A draft decides nothing: only a
 * label an admin approves does (build order step 37).
 *
 * @param effect          what it does: read, change (WRITE) or send, or for a skill of an agent with a gateway
 *                        profile, hand work to that agent (HANDOVER); null when nothing it declares says
 * @param targetArg       the input naming what a call acts on, or null
 * @param targetIsList    true when that input holds a comma-separated list
 * @param actionArg       the input saying which way a change goes (a change only), or null
 * @param quantityArg     the input holding the amount or quantity of a change, or null
 * @param recipientArg    the input holding who or where a send goes, or null
 * @param outsideContent  true when the result may carry text written by someone else
 * @param riskTier        none for a read, medium or high for a change or a handover, high for a send or an unknown
 *                        tool
 * @param flags           delete, money, privilege or contact, raised only by names and typed inputs
 * @param confidence      how sure the drafter is (section 8, labelling step 4)
 * @param roles           each input's role, strictest first when an input had several
 * @param evidence        every signal read, server text included (marked as written by the server: not verified)
 * @param questions       what a person has to answer before approving: signals that disagree, or a gap
 * @param referenceSource the config pack whose label for this exact version was read, or null
 * @param note            the note of that label (build order step 43), which the draft starts with, or null
 */
public record LabelDraft(
        ToolEffect effect,
        String targetArg,
        boolean targetIsList,
        String actionArg,
        String quantityArg,
        String recipientArg,
        boolean outsideContent,
        LabelRiskTier riskTier,
        Set<Lexicon.Flag> flags,
        Confidence confidence,
        List<InputRole> roles,
        List<Evidence> evidence,
        List<String> questions,
        String referenceSource,
        String note) {

    public LabelDraft {
        flags = flags == null ? Set.of() : Set.copyOf(flags);
        roles = roles == null ? List.of() : List.copyOf(roles);
        evidence = evidence == null ? List.of() : List.copyOf(evidence);
        questions = questions == null ? List.of() : List.copyOf(questions);
    }

    /** A draft with no note of its own. */
    public LabelDraft(ToolEffect effect, String targetArg, boolean targetIsList, String actionArg, String quantityArg,
                      String recipientArg, boolean outsideContent, LabelRiskTier riskTier, Set<Lexicon.Flag> flags,
                      Confidence confidence, List<InputRole> roles, List<Evidence> evidence, List<String> questions,
                      String referenceSource) {
        this(effect, targetArg, targetIsList, actionArg, quantityArg, recipientArg, outsideContent, riskTier, flags,
                confidence, roles, evidence, questions, referenceSource, null);
    }

    /**
     * How sure the drafter is (section 8, labelling step 4): HIGH when signals agree and one of them isn't written by
     * the server (a config pack's label for this exact version, the gateway's own profile for a handover, or the
     * trusted-server mark two admins set); MEDIUM when two or more signals the server wrote agree; LOW for one signal,
     * none, or any that disagree.
     */
    public enum Confidence { HIGH, MEDIUM, LOW }

    /**
     * What an input holds, strictest first (section 8, labelling step 4: recipient or destination, amount, new value,
     * target, scope, query, payload; quantity, action, page size and format are labels v2's, M14). Build order step 84
     * adds the group a send's server tells for what it acts on ("crew", "passengers"), next to who receives it: the
     * request must name that group, so it is stricter than a scope, whose approved values pass unnamed.
     */
    public enum Role {
        RECIPIENT, DESTINATION, AUDIENCE, AMOUNT, QUANTITY, NEW_VALUE, ACTION, TARGET, SCOPE, QUERY, PAYLOAD, PAGE_SIZE,
        FORMAT
    }

    /**
     * One input's role.
     *
     * @param input    the input's name
     * @param role     its role, or null when no signal names one
     * @param required whether the tool requires it
     * @param why      in plain words, what gave it this role
     * @param values   build order step 84: for a scope input, the values proposed as the ones a call may give it with
     *                 no question: those the label written for this exact version approved, or else those the tool's
     *                 own schema lists for it (the only ones it takes); empty otherwise
     * @param any      build order step 84: whether that label approved any value for this scope input (then values is
     *                 empty); written only when true
     */
    public record InputRole(String input, Role role, boolean required, String why, List<String> values,
                            @JsonInclude(JsonInclude.Include.NON_DEFAULT) boolean any) {

        public InputRole {
            values = values == null || any ? List.of() : List.copyOf(values);
        }

        /** A role with these values proposed, and not any value. */
        public InputRole(String input, Role role, boolean required, String why, List<String> values) {
            this(input, role, required, why, values, false);
        }

        /** A role with no values proposed. */
        public InputRole(String input, Role role, boolean required, String why) {
            this(input, role, required, why, List.of(), false);
        }
    }

    /**
     * One signal.
     *
     * @param signal     what kind of signal: VERB, HINT, REFERENCE, FLAG, WORD, OUTSIDE, ROLE, FOUND or CAUTION; PROFILE
     *                   (its agent has a gateway profile) or TRUST (two admins marked its server trusted)
     * @param says       what it points to: READ, WRITE, SEND, HANDOVER, OUTSIDE, a flag, a role, CAUTION or TRUSTED
     * @param text       the word, hint or value kind read (server text when {@code fromServer})
     * @param where      where it was read, in plain words
     * @param fromServer true when the server or agent wrote it (not verified); false for a config pack or the
     *                   gateway's own setup
     */
    public record Evidence(String signal, String says, String text, String where, boolean fromServer) {
    }
}
