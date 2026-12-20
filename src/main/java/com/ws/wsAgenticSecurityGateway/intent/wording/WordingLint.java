package com.ws.wsAgenticSecurityGateway.intent.wording;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * What a text people read must never show (build order step 52): the gateway's own details. A text may not carry an
 * internal id (a UUID or a long hex string), one of the gateway's rule ids ("intent-..."), a fact name ("intentXxx"),
 * a code name (UPPER_SNAKE), a file path, or a {fill} the gateway doesn't fill in for it. The config pack validator
 * refuses wording that breaks one of these, and a test runs it over every shipped pack and every neutral default.
 */
public final class WordingLint {

    private static final Pattern UUID_LIKE = Pattern.compile(
            "(?i)\\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\\b");
    private static final Pattern LONG_HEX = Pattern.compile("(?i)\\b[0-9a-f]{16,}\\b");
    private static final Pattern RULE_ID = Pattern.compile("\\bintent-[a-z0-9]+(-[a-z0-9]+)*\\b");
    private static final Pattern FACT_NAME = Pattern.compile("\\bintent[A-Z][A-Za-z]*\\b");
    private static final Pattern CODE_NAME = Pattern.compile("\\b[A-Z][A-Z0-9]*(_[A-Z0-9]+)+\\b");
    private static final Pattern FILE_PATH = Pattern.compile(
            "(?i)(\\b[\\w.-]+/[\\w.-]+/[\\w./-]+)|(\\b[\\w-]+\\.(java|json|ya?ml|md|properties|tsv|sql|js|py)\\b)"
                    + "|(\\b[a-z]:\\\\)|(~/)");
    private static final Pattern FILL = Pattern.compile("\\{([^{}]*)}");

    private WordingLint() {
    }

    /**
     * What is wrong with a text, in plain words for the admin; empty when nothing is.
     *
     * @param text  the text
     * @param fills the {fills} the gateway fills in for it, or null to leave the fills unchecked (a caller that checks
     *              them itself)
     */
    public static List<String> problems(String text, Set<String> fills) {
        List<String> out = new ArrayList<>();
        if (text == null || text.isEmpty()) {
            return out;
        }
        if (UUID_LIKE.matcher(text).find() || LONG_HEX.matcher(text).find()) {
            out.add("an internal id");
        }
        if (RULE_ID.matcher(text).find()) {
            out.add("a rule id");
        }
        if (FACT_NAME.matcher(text).find()) {
            out.add("a fact name");
        }
        if (CODE_NAME.matcher(text).find()) {
            out.add("a code name");
        }
        if (FILE_PATH.matcher(text).find()) {
            out.add("a file path");
        }
        if (fills == null) {
            return out;
        }
        Set<String> unknown = new TreeSet<>();
        Matcher m = FILL.matcher(text);
        while (m.find()) {
            if (!fills.contains(m.group(1))) {
                unknown.add("{" + m.group(1) + "}");
            }
        }
        if (!unknown.isEmpty()) {
            out.add("a placeholder the gateway doesn't fill in (" + String.join(", ", unknown) + ")");
        }
        return out;
    }
}
