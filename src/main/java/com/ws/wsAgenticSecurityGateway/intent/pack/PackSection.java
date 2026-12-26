package com.ws.wsAgenticSecurityGateway.intent.pack;

/**
 * The sections of a config pack (engine plan section 7, build order step 45), in the order a pack view lists them.
 * Each section holds items of one sort; an item's key is unique within its section.
 */
public enum PackSection {

    /** The kinds of value people name, with their shape. */
    KIND("Kinds", "Kinds of value people name"),
    /** What people can ask for, with the words that tell one action from another. */
    ACTION("Actions", "What people can ask for"),
    /** The forms a request can take, the parts the gateway reads from a person's words. */
    FORM("Request forms", "The forms a request can take"),
    /** What people read. */
    WORDING("Wording", "What people read"),
    /** Limits that may only be lower than the gateway's own. */
    LIMIT("Limits", "Limits, never above the gateway's own"),
    /** Which actions ask the person, and how long a card waits. */
    APPROVAL("Approvals", "Which actions ask the person"),
    /** Which tool returns which kind of value. */
    RELATION("Relations", "Which tool returns which kind of value"),
    /**
     * What people can start a request from (build order step 75): the suggestions the person's app shows under its
     * message box. A message that is one of them, word for word, counts as typed.
     */
    SUGGESTION("Suggestions", "What people can start a request from"),
    /**
     * Example requests and how each reads (build order step 77): the request reader is shown them with the door's
     * request form, so it reads requests like them the same way, and the form's quality is measured on them.
     */
    EXAMPLE("Examples", "Example requests and how each reads"),
    /**
     * Names people use for a value and the value each name means (build order step 78): reference data an admin
     * approves. A kind whose names may be read as values turns a name into a value only through these, never through
     * what the request reader remembers.
     */
    ALIAS("Aliases", "Names people use for a value, and the value each name means"),
    /**
     * The steps a big goal takes (build order step 114): a request that uses one of a plan's phrases and leaves out
     * something the plan needs runs nothing until the person fills in the plan's card and confirms it. Plans come only
     * from a pack an admin approved; the assistant never writes one.
     */
    PLAN("Plans", "The steps a big goal takes, which the person fills in and confirms before anything runs");

    private final String title;
    private final String about;

    PackSection(String title, String about) {
        this.title = title;
        this.about = about;
    }

    /** The section's name for people. */
    public String title() {
        return title;
    }

    /** One line on what the section holds, for people. */
    public String about() {
        return about;
    }

    /** The section with this name, or null for anything else. */
    public static PackSection of(String name) {
        if (name == null) {
            return null;
        }
        for (PackSection s : values()) {
            if (s.name().equals(name)) {
                return s;
            }
        }
        return null;
    }
}
