package com.ws.wsAgenticSecurityGateway.intent.controller;

import com.ws.wsAgenticSecurityGateway.intent.report.IntentActivityService;
import com.ws.wsAgenticSecurityGateway.security.admin.AdminActor;
import jakarta.servlet.http.HttpServletRequest;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.time.ZoneId;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Build order step 17: how often the gateway allowed, blocked or asked about the steps of the admin's tenant, and how
 * often each intent rule did, by day, agent, tool, person and what each step does; in Watch only, what On would have
 * done. Behind the admin sign-in; the tenant is always the one the admin's sign-in belongs to.
 * <ul>
 *   <li>GET /api/admin/intent/activity?days&amp;zone: the last {@code days} days (1 to 30, 7 by default; more or
 *       fewer are shown as the nearest of those) in the IANA {@code zone} (UTC by default), today included.</li>
 * </ul>
 */
@Slf4j
@RestController
@RequestMapping("/api/admin/intent")
public class IntentActivityController {

    static final String NOT_SIGNED_IN = "Sign in as a gateway admin to use this page.";
    static final String BAD_DAYS = "Choose how many days to show, from 1 to 30.";
    static final String UNAVAILABLE = "The activity can't be read right now. Try again shortly.";
    private static final Pattern DAYS = Pattern.compile("[0-9]{1,6}");

    private final IntentActivityService activity;

    public IntentActivityController(IntentActivityService activity) {
        this.activity = activity;
    }

    @GetMapping("/activity")
    public ResponseEntity<?> activity(HttpServletRequest request, @RequestParam(required = false) String days,
                                      @RequestParam(required = false) String zone) {
        AdminActor admin = AdminActor.of(request);
        if (admin == null) {
            return error(HttpStatus.UNAUTHORIZED, NOT_SIGNED_IN);
        }
        Integer shown = daysOf(days);
        if (shown == null) {
            return error(HttpStatus.BAD_REQUEST, BAD_DAYS);
        }
        ZoneId z = ApprovalQueueController.zoneOf(zone);
        if (z == null) {
            return error(HttpStatus.BAD_REQUEST, ApprovalQueueController.BAD_ZONE);
        }
        try {
            return ResponseEntity.ok().cacheControl(CacheControl.noStore())
                    .body(activity.activity(admin.tenant(), shown, z));
        } catch (RuntimeException e) {
            log.warn("Intent activity: couldn't read the decision records ({})", e.getClass().getSimpleName());
            return error(HttpStatus.SERVICE_UNAVAILABLE, UNAVAILABLE);
        }
    }

    /** The days asked for, as 1 to 30; none means the default; anything but a whole number is refused (null). */
    static Integer daysOf(String days) {
        if (days == null || days.isBlank()) {
            return IntentActivityService.DEFAULT_DAYS;
        }
        String d = days.trim();
        if (!DAYS.matcher(d).matches()) {
            return null;
        }
        return IntentActivityService.days(Integer.parseInt(d));
    }

    private static ResponseEntity<Map<String, String>> error(HttpStatus status, String text) {
        return ResponseEntity.status(status).cacheControl(CacheControl.noStore()).body(Map.of("error", text));
    }
}
