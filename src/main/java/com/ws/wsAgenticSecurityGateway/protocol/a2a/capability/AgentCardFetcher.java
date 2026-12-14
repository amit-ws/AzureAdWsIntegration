package com.ws.wsAgenticSecurityGateway.protocol.a2a.capability;

import org.a2aproject.sdk.grpc.utils.JSONRPCUtils;
import org.a2aproject.sdk.grpc.utils.ProtoUtils;
import org.a2aproject.sdk.spec.AgentCard;
import org.a2aproject.sdk.util.Utils;
import org.springframework.stereotype.Component;

import java.io.ByteArrayOutputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Flow;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/**
 * Reads an agent's card from its address, within bounds: 5 s to connect, 10 s for the whole read, at most 256 KiB,
 * and redirects only within the address the admin named. A redirect is followed by hand, at most 3 times, and only to
 * the same origin (scheme, host and port) or the same host's move from http on port 80 to https on port 443; any other
 * target is refused, so a card address can't send the gateway to another server or from https to http. The card is
 * read from the same address the A2A library's resolver uses and parsed the same way, and its text comes back as it
 * arrived, so what the agent declares can be fingerprinted from its own bytes. Every refusal is one plain sentence,
 * which the admin who adds an agent sees as it is.
 */
@Component
public class AgentCardFetcher {

    /** The most a card may hold: 256 KiB. */
    public static final int MOST_BYTES = 256 * 1024;
    static final int MOST_REDIRECTS = 3;
    static final String WELL_KNOWN = "/.well-known/agent-card.json";

    public static final String REDIRECT_REFUSED = "The agent's card address redirects to a different server or to an "
            + "unencrypted address, which isn't allowed.";
    public static final String TOO_MANY_REDIRECTS = "The agent's card address redirects too many times.";
    public static final String TOO_LARGE = "The agent's card is larger than 256 KiB.";
    public static final String TIMED_OUT = "The agent's card didn't arrive in time.";
    public static final String UNREADABLE = "The agent's card couldn't be read.";
    public static final String UNREACHABLE = "The agent's card address couldn't be reached.";
    public static final String NOT_AN_ADDRESS = "The agent's card address isn't a valid web address.";

    private static final Set<Integer> REDIRECTS = Set.of(301, 302, 303, 307, 308);

    /** Why a card couldn't be had: the fetch failed, or what arrived couldn't be read as a card. */
    public enum Failure { FETCH_FAILED, UNREADABLE }

    /** A card that couldn't be had, with one plain sentence saying why. */
    public static class CardFetchException extends IllegalArgumentException {
        private final Failure failure;

        public CardFetchException(Failure failure, String sentence) {
            super(sentence);
            this.failure = failure;
        }

        public Failure failure() {
            return failure;
        }
    }

    /** A card as it arrived (its text) and as the A2A library reads it. */
    public record Fetched(String raw, AgentCard card) {
    }

    private final HttpClient client;
    private final Duration total;
    private final int mostBytes;

    public AgentCardFetcher() {
        this(Duration.ofSeconds(5), Duration.ofSeconds(10), MOST_BYTES);
    }

    AgentCardFetcher(Duration connect, Duration total, int mostBytes) {
        this.client = HttpClient.newBuilder()
                .connectTimeout(connect)
                .followRedirects(HttpClient.Redirect.NEVER)
                .version(HttpClient.Version.HTTP_1_1)
                .build();
        this.total = total;
        this.mostBytes = mostBytes;
    }

    /** Reads the card the agent at this base address serves. Throws {@link CardFetchException} with the reason. */
    public Fetched fetch(String baseUrl) {
        URI uri = cardUri(baseUrl);
        long deadline = System.nanoTime() + total.toNanos();
        for (int redirects = 0; ; redirects++) {
            HttpResponse<byte[]> response = send(uri, deadline);
            int status = response.statusCode();
            if (REDIRECTS.contains(status)) {
                if (redirects >= MOST_REDIRECTS) {
                    throw failed(TOO_MANY_REDIRECTS);
                }
                URI next = location(uri, response);
                if (!redirectAllowed(uri, next)) {
                    throw failed(REDIRECT_REFUSED);
                }
                uri = next;
                continue;
            }
            if (status < 200 || status > 299) {
                throw failed(statusSentence(status));
            }
            String raw = new String(response.body(), StandardCharsets.UTF_8);
            return new Fetched(raw, parse(raw));
        }
    }

    /** The sentence for an address that answered with a status other than success or an allowed redirect. */
    public static String statusSentence(int status) {
        return "The agent's card address answered with status " + status + ".";
    }

    /**
     * Whether a card read may follow a redirect from one address to another: the same origin (scheme, host and port,
     * with the default port written out), or the same host's move from http on port 80 to https on port 443. Anything
     * else is refused: another host, another port, https to http, or a scheme other than http and https.
     */
    public static boolean redirectAllowed(URI from, URI to) {
        if (from == null || to == null) {
            return false;
        }
        String fromScheme = lower(from.getScheme());
        String toScheme = lower(to.getScheme());
        if (!isWeb(fromScheme) || !isWeb(toScheme)) {
            return false;
        }
        String fromHost = lower(from.getHost());
        if (fromHost == null || !fromHost.equals(lower(to.getHost()))) {
            return false;
        }
        int fromPort = port(from, fromScheme);
        int toPort = port(to, toScheme);
        if (fromScheme.equals(toScheme)) {
            return fromPort == toPort;
        }
        return "http".equals(fromScheme) && "https".equals(toScheme) && fromPort == 80 && toPort == 443;
    }

    /** The card's address for a base address: the A2A library's own rule (its resolver reads the same address). */
    static String cardUrl(String baseUrl) {
        try {
            String base = Utils.buildBaseUrl(Utils.stripWellKnownSuffix(baseUrl), null);
            Utils.validateAbsoluteUrl(base);
            return Utils.buildCardUrl(base, WELL_KNOWN);
        } catch (Exception e) {
            throw failed(NOT_AN_ADDRESS);
        }
    }

    /** Parses a card's text the way the A2A library's resolver does. */
    static AgentCard parse(String raw) {
        try {
            org.a2aproject.sdk.grpc.AgentCard.Builder builder = org.a2aproject.sdk.grpc.AgentCard.newBuilder();
            JSONRPCUtils.parseJsonString(raw, builder, "", true);
            return ProtoUtils.FromProto.agentCard(builder);
        } catch (Exception e) {
            throw new CardFetchException(Failure.UNREADABLE, UNREADABLE);
        }
    }

    private static URI cardUri(String baseUrl) {
        if (baseUrl == null || baseUrl.isBlank()) {
            throw failed(NOT_AN_ADDRESS);
        }
        URI uri;
        try {
            uri = URI.create(cardUrl(baseUrl.trim()));
        } catch (IllegalArgumentException e) {
            throw e instanceof CardFetchException c ? c : failed(NOT_AN_ADDRESS);
        }
        if (!isWeb(lower(uri.getScheme())) || uri.getHost() == null) {
            throw failed(NOT_AN_ADDRESS);
        }
        return uri;
    }

    private HttpResponse<byte[]> send(URI uri, long deadline) {
        long left = deadline - System.nanoTime();
        if (left <= 0) {
            throw failed(TIMED_OUT);
        }
        HttpRequest request = HttpRequest.newBuilder(uri)
                .timeout(Duration.ofNanos(left))
                .header("Accept", "application/json")
                .GET()
                .build();
        CompletableFuture<HttpResponse<byte[]>> pending = client.sendAsync(request, info ->
                info.statusCode() >= 200 && info.statusCode() <= 299
                        ? new Capped(mostBytes, info.headers().firstValueAsLong("content-length").orElse(-1))
                        : HttpResponse.BodySubscribers.replacing(new byte[0]));
        try {
            return pending.get(left, TimeUnit.NANOSECONDS);
        } catch (TimeoutException e) {
            pending.cancel(true);
            throw failed(TIMED_OUT);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            pending.cancel(true);
            throw failed(UNREACHABLE);
        } catch (ExecutionException e) {
            for (Throwable cause = e.getCause(); cause != null; cause = cause.getCause()) {
                if (cause instanceof TooLarge) {
                    throw failed(TOO_LARGE);
                }
                if (cause instanceof HttpTimeoutException) {
                    throw failed(TIMED_OUT);
                }
            }
            throw failed(UNREACHABLE);
        }
    }

    private static URI location(URI from, HttpResponse<?> response) {
        String value = response.headers().firstValue("location").orElse(null);
        if (value == null || value.isBlank()) {
            throw failed(statusSentence(response.statusCode()));
        }
        try {
            return from.resolve(value.trim());
        } catch (IllegalArgumentException e) {
            throw failed(REDIRECT_REFUSED);
        }
    }

    private static CardFetchException failed(String sentence) {
        return new CardFetchException(Failure.FETCH_FAILED, sentence);
    }

    private static boolean isWeb(String scheme) {
        return "http".equals(scheme) || "https".equals(scheme);
    }

    private static String lower(String s) {
        return s == null ? null : s.toLowerCase(Locale.ROOT);
    }

    private static int port(URI uri, String scheme) {
        if (uri.getPort() != -1) {
            return uri.getPort();
        }
        return "https".equals(scheme) ? 443 : 80;
    }

    /** A body past the cap. */
    private static final class TooLarge extends RuntimeException {
        TooLarge() {
            super(TOO_LARGE, null, false, false);
        }
    }

    /** Collects a body up to the cap, and stops reading the moment it would pass it. */
    private static final class Capped implements HttpResponse.BodySubscriber<byte[]> {
        private final int most;
        private final long declared;
        private final CompletableFuture<byte[]> result = new CompletableFuture<>();
        private final ByteArrayOutputStream out = new ByteArrayOutputStream();
        private Flow.Subscription subscription;
        private boolean done;

        Capped(int most, long declared) {
            this.most = most;
            this.declared = declared;
        }

        @Override
        public CompletionStage<byte[]> getBody() {
            return result;
        }

        @Override
        public void onSubscribe(Flow.Subscription s) {
            subscription = s;
            if (declared > most) {
                stop();
                return;
            }
            s.request(Long.MAX_VALUE);
        }

        @Override
        public void onNext(List<ByteBuffer> items) {
            if (done) {
                return;
            }
            for (ByteBuffer b : items) {
                int n = b.remaining();
                if (out.size() + (long) n > most) {
                    stop();
                    return;
                }
                byte[] chunk = new byte[n];
                b.get(chunk);
                out.write(chunk, 0, n);
            }
        }

        @Override
        public void onError(Throwable t) {
            if (!done) {
                done = true;
                result.completeExceptionally(t);
            }
        }

        @Override
        public void onComplete() {
            if (!done) {
                done = true;
                result.complete(out.toByteArray());
            }
        }

        private void stop() {
            done = true;
            subscription.cancel();
            result.completeExceptionally(new TooLarge());
        }
    }
}
