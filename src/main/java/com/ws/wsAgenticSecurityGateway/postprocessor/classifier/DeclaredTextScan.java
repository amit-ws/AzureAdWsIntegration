package com.ws.wsAgenticSecurityGateway.postprocessor.classifier;

import java.util.ArrayList;
import java.util.List;

/**
 * The built-in recognizers, run over text a tool or agent declares about itself (engine plan section 8, labelling step
 * 2: the label drafter reuses the post-processor's recognizers and its nearby-word scoring). Returns what was found,
 * never the text found: each finding is the recognizer's id, its category and its confidence after the same
 * nearby-word boost the post-processor gives, and only findings at or above the post-processor's own bar are kept.
 * Plain code: no Spring, no state.
 */
public final class DeclaredTextScan {

    private DeclaredTextScan() {
    }

    /** The post-processor's bar: a weaker finding with no word near it that backs it is left out. */
    static final double BAR = 0.60;

    /** The longest text read; a longer one is read only up to this. */
    static final int MAX_TEXT = 16_384;

    /**
     * One finding.
     *
     * @param matcher    the recognizer's stable id, such as {@code email} or {@code prompt_injection}
     * @param category   its category, such as {@code PII} or {@code INJECTION}
     * @param confidence in [0, 1], after the nearby-word boost
     */
    public record Finding(String matcher, String category, double confidence) {
    }

    /** Every finding in the text, in recognizer order. Never null. */
    public static List<Finding> scan(String text) {
        if (text == null || text.isBlank()) {
            return List.of();
        }
        String t = text.length() > MAX_TEXT ? text.substring(0, MAX_TEXT) : text;
        List<Finding> out = new ArrayList<>();
        for (Recognizer r : BuiltInRecognizers.all()) {
            for (Recognition rec : r.find(t)) {
                double confidence = ContextScorer.boosted(rec.confidence(), rec.contextKey(), t, rec.start(),
                        rec.end());
                if (confidence >= BAR) {
                    out.add(new Finding(rec.matcher(), rec.category(), confidence));
                }
            }
        }
        return List.copyOf(out);
    }
}
