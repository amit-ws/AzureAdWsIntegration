package com.ws.wsAgenticSecurityGateway.intent.controller;

import com.ws.wsAgenticSecurityGateway.intent.report.ReaderReportService;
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

import java.util.Map;
import java.util.regex.Pattern;

/**
 * Build order step 19: the Request reader card, behind the admin sign-in. The counts are always for the tenant the
 * admin's sign-in belongs to; the reader's state is this gateway's.
 * <ul>
 *   <li>GET /api/admin/intent/reader?days: the last {@code days} days (1 to 30, 1 by default; more or fewer are shown as
 *       the nearest of those).</li>
 * </ul>
 */
@Slf4j
@RestController
@RequestMapping("/api/admin/intent")
public class RequestReaderController {

    static final String NOT_SIGNED_IN = IntentActivityController.NOT_SIGNED_IN;
    static final String BAD_DAYS = IntentActivityController.BAD_DAYS;
    static final String UNAVAILABLE = "The request reader's figures can't be read right now. Try again shortly.";
    private static final Pattern DAYS = Pattern.compile("[0-9]{1,6}");

    private final ReaderReportService reader;

    public RequestReaderController(ReaderReportService reader) {
        this.reader = reader;
    }

    @GetMapping("/reader")
    public ResponseEntity<?> reader(HttpServletRequest request, @RequestParam(required = false) String days) {
        AdminActor admin = AdminActor.of(request);
        if (admin == null) {
            return error(HttpStatus.UNAUTHORIZED, NOT_SIGNED_IN);
        }
        Integer shown = daysOf(days);
        if (shown == null) {
            return error(HttpStatus.BAD_REQUEST, BAD_DAYS);
        }
        try {
            return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(reader.report(admin.tenant(), shown));
        } catch (RuntimeException e) {
            log.warn("Request reader: couldn't read its figures ({})", e.getClass().getSimpleName());
            return error(HttpStatus.SERVICE_UNAVAILABLE, UNAVAILABLE);
        }
    }

    /** The days asked for, as 1 to 30; none means the last day; anything but a whole number is refused (null). */
    static Integer daysOf(String days) {
        if (days == null || days.isBlank()) {
            return ReaderReportService.DEFAULT_DAYS;
        }
        String d = days.trim();
        if (!DAYS.matcher(d).matches()) {
            return null;
        }
        return ReaderReportService.days(Integer.parseInt(d));
    }

    private static ResponseEntity<Map<String, String>> error(HttpStatus status, String text) {
        return ResponseEntity.status(status).cacheControl(CacheControl.noStore()).body(Map.of("error", text));
    }
}
