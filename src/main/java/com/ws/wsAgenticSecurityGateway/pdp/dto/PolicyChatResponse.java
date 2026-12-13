package com.ws.wsAgenticSecurityGateway.pdp.dto;

import lombok.AllArgsConstructor;
import lombok.Builder;

import java.util.List;
import lombok.Data;
import lombok.NoArgsConstructor;

@Data
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class PolicyChatResponse {

    private boolean success;

    private String policyText;

    private String suggestedName;

    private String description;

    private String effect;

    private String explanation;

    private String error;

    private String source;

    private boolean conversationComplete;

    private String followUpQuestion;

    private String validationError;

    /** Every problem the save check found in the policy text, each with the part it is about; empty when it passes. */
    private List<com.ws.wsAgenticSecurityGateway.pdp.service.PolicyReadCheck.Problem> validationProblems;

    private String semanticWarning;

    public static PolicyChatResponse error(String message) {
        return PolicyChatResponse.builder()
                .success(false)
                .error(message)
                .conversationComplete(true)
                .build();
    }
}
