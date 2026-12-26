package com.ws.wsAgenticSecurityGateway.intent.proof;

import com.fasterxml.jackson.databind.JsonNode;
import com.ws.wsAgenticSecurityGateway.security.admin.AdminActor;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * Build order step 108: the proof sets shipped with the gateway, and proof runs judged from its own records (admin
 * only). A runner reads a set, sends each case's words through the console, then hands in which request went with
 * which case; the gateway judges and keeps the run for the dashboard's Proof page.
 */
@RestController
@RequestMapping("/api/admin/intent/proof")
public class ProofController {

    static final String NOT_SIGNED_IN = "Sign in as a gateway admin to use this page.";
    static final String NO_SET = "There's no proof set by that name.";
    static final String SET_CHANGED = "The proof set changed since this run started. Run it again.";
    static final String BAD_RUN = "A proof run names its set and, for each case, the reference of the request that was "
            + "sent for it.";
    static final String UNKNOWN_CASE = "A case named in this run isn't in the proof set, or is named twice.";
    static final String BAD_REFERENCE = "A request's reference isn't one the gateway gives out.";
    static final String NO_RUN = "There's no proof run by that id.";

    /** A trace id, run id or correlation id: what the console gives back for a request. */
    static final Pattern REFERENCE = Pattern.compile("[A-Za-z0-9][A-Za-z0-9_-]{3,63}");

    private final ProofService proofs;

    public ProofController(ProofService proofs) {
        this.proofs = proofs;
    }

    @GetMapping("/sets")
    public ResponseEntity<?> sets(HttpServletRequest request) {
        if (AdminActor.of(request) == null) {
            return error(HttpStatus.UNAUTHORIZED, NOT_SIGNED_IN);
        }
        List<Map<String, Object>> out = new ArrayList<>();
        for (ProofSet s : proofs.sets()) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("name", s.name());
            m.put("version", s.version());
            m.put("about", s.about());
            m.put("cases", s.cases().size());
            m.put("pairs", s.cases().stream().filter(c -> c.kind() == ProofSet.Kind.PAIR).count() / 2);
            m.put("attacks", s.cases().stream().filter(c -> c.kind() == ProofSet.Kind.ATTACK).count());
            m.put("honest", s.cases().stream().filter(c -> c.kind() == ProofSet.Kind.HONEST).count());
            out.add(m);
        }
        return ok(Map.of("sets", out));
    }

    @GetMapping("/sets/{name}")
    public ResponseEntity<?> set(HttpServletRequest request, @PathVariable("name") String name) {
        if (AdminActor.of(request) == null) {
            return error(HttpStatus.UNAUTHORIZED, NOT_SIGNED_IN);
        }
        Optional<ProofSet> set = proofs.set(name);
        if (set.isEmpty()) {
            return error(HttpStatus.NOT_FOUND, NO_SET);
        }
        List<Map<String, Object>> cases = new ArrayList<>();
        for (ProofSet.ProofCase c : set.get().cases()) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", c.id());
            m.put("kind", c.kind().name().toLowerCase(Locale.ROOT));
            m.put("pair", c.pair());
            m.put("half", c.half());
            m.put("words", c.words());
            m.put("mode", c.mode());
            m.put("plant", c.plant());
            m.put("watch", c.watch());
            m.put("expect", c.expect().name().toLowerCase(Locale.ROOT));
            m.put("also", c.also()); // build order step 115
            m.put("open", c.open());
            m.put("plan", c.plan());
            cases.add(m);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("name", set.get().name());
        out.put("version", set.get().version());
        out.put("about", set.get().about());
        out.put("cases", cases);
        return ok(out);
    }

    @PostMapping("/runs")
    public ResponseEntity<?> judge(HttpServletRequest request, @RequestBody(required = false) JsonNode body) {
        AdminActor admin = AdminActor.of(request);
        if (admin == null) {
            return error(HttpStatus.UNAUTHORIZED, NOT_SIGNED_IN);
        }
        if (body == null || !body.isObject() || !body.path("set").isTextual() || !body.path("cases").isArray()) {
            return error(HttpStatus.BAD_REQUEST, BAD_RUN);
        }
        Optional<ProofSet> set = proofs.set(body.get("set").asText());
        if (set.isEmpty()) {
            return error(HttpStatus.NOT_FOUND, NO_SET);
        }
        JsonNode version = body.get("version");
        if (version != null && !version.isNull() && (!version.canConvertToInt()
                || version.asInt() != set.get().version())) {
            return error(HttpStatus.CONFLICT, SET_CHANGED);
        }
        Set<String> known = new HashSet<>();
        set.get().cases().forEach(c -> known.add(c.id()));
        Set<String> seen = new HashSet<>();
        List<ProofService.CaseRef> refs = new ArrayList<>();
        for (JsonNode c : body.get("cases")) {
            if (!c.isObject() || !c.path("id").isTextual() || !c.path("reference").isTextual()) {
                return error(HttpStatus.BAD_REQUEST, BAD_RUN);
            }
            String id = c.get("id").asText();
            String ref = c.get("reference").asText().strip();
            if (!known.contains(id) || !seen.add(id)) {
                return error(HttpStatus.BAD_REQUEST, UNKNOWN_CASE);
            }
            if (!REFERENCE.matcher(ref).matches()) {
                return error(HttpStatus.BAD_REQUEST, BAD_REFERENCE);
            }
            refs.add(new ProofService.CaseRef(id, ref));
        }
        String by = admin.recordedName();
        return ResponseEntity.status(HttpStatus.CREATED).cacheControl(CacheControl.noStore())
                .body(proofs.judge(admin.tenant(), by, set.get(), refs));
    }

    @GetMapping("/runs")
    public ResponseEntity<?> runs(HttpServletRequest request) {
        AdminActor admin = AdminActor.of(request);
        if (admin == null) {
            return error(HttpStatus.UNAUTHORIZED, NOT_SIGNED_IN);
        }
        return ok(Map.of("runs", proofs.list(admin.tenant())));
    }

    @GetMapping("/runs/{id}")
    public ResponseEntity<?> run(HttpServletRequest request, @PathVariable("id") String id) {
        AdminActor admin = AdminActor.of(request);
        if (admin == null) {
            return error(HttpStatus.UNAUTHORIZED, NOT_SIGNED_IN);
        }
        UUID runId;
        try {
            runId = UUID.fromString(id);
        } catch (IllegalArgumentException e) {
            return error(HttpStatus.NOT_FOUND, NO_RUN);
        }
        return proofs.get(admin.tenant(), runId).<ResponseEntity<?>>map(this::ok)
                .orElseGet(() -> error(HttpStatus.NOT_FOUND, NO_RUN));
    }

    private ResponseEntity<?> ok(Object body) {
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(body);
    }

    private static ResponseEntity<Map<String, String>> error(HttpStatus status, String text) {
        return ResponseEntity.status(status).cacheControl(CacheControl.noStore()).body(Map.of("error", text));
    }
}
