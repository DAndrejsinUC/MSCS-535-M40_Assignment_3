import io.javalin.Javalin;
import io.javalin.http.Context;
import io.javalin.http.HttpStatus;

import java.security.SecureRandom;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;

// Question 1 Code

/**
 * L7Demo — A tiny Javalin app that SHOWS Layer-7 (Application layer) protections.
 *
 * What this demonstrates:
 *  1) Security headers (CSP, HSTS, X-Frame-Options, nosniff, Referrer-Policy)
 *     -> Mitigates XSS, clickjacking, SSL-strip, and MIME sniffing.
 *  2) CORS allow-list
 *     -> Prevents other origins from making credentialed requests to our API.
 *  3) CSRF token (double-submit: cookie + header)
 *     -> Blocks cross-site request forgery on state-changing requests.
 *  4) Input validation (allow-list regex + length caps)
 *     -> Shrinks injection/XSS surface by rejecting unexpected characters early.
 *  5) Per-IP rate limiting (sliding window)
 *     -> Throttles brute-force and request floods at the application boundary.
 *  6) Safe error handling
 *     -> Avoids leaking stack traces and internals to clients.
 *
 * NOTE: Everything is intentionally in-memory and minimal for assignment clarity.
 *       In production you’d externalize sessions, persist tokens, and add auth.
 */
public class L7Demo {

  // --- Simple in-memory stores (assignment-level, not production) ---
  // CSRF "session" store: SID cookie -> last issued CSRF token
  private static final Map<String, String> csrfTokens = new ConcurrentHashMap<>();

  // Rate limiter store: client IP -> timestamps of recent requests
  private static final Map<String, Deque<Long>> ipHits = new ConcurrentHashMap<>();

  private static final SecureRandom RNG = new SecureRandom();

  // Input validation: allow only common text chars, max length 200.
  // This reduces XSS/injection payload surface at the app boundary.
  private static final Pattern SAFE_TEXT =
      Pattern.compile("^[A-Za-z0-9 _.,!?:;\\-()\\n\\r]{1,200}$");

  // CORS allow-list: only this origin may send credentialed requests.
  private static final Set<String> ALLOWED_ORIGINS = Set.of("http://localhost:3000");

  public static void main(String[] args) {
    var app = Javalin.create(config -> {
      config.http.defaultContentType = "application/json";
      config.plugins.enableDevLogging(); // helpful during demo
    });

    // --- Global middleware: headers, CORS, rate-limit before handlers run ---
    app.before(ctx -> {
      addSecurityHeaders(ctx);       // L7 hardening via browser security headers
      enforceCors(ctx);              // Only allowed origins can interact (with credentials)
      rateLimit(ctx, 100, 60_000);   // Throttle abuse: 100 req / 60s / IP
    });

    // SAFE error handling (L7 information disclosure)
    app.exception(Exception.class, (e, ctx) -> {
      e.printStackTrace(); // visible in console for the class demo; don't do in prod
      // Generic client message: prevents leaking stack traces/SQL/details
      ctx.status(HttpStatus.INTERNAL_SERVER_ERROR).result("{\"error\":\"Unexpected error\"}");
    });

    // Health check: simple GET that also returns our security headers
    app.get("/health", ctx -> ctx.result("{\"ok\":true}"));

    // CSRF token endpoint (double-submit pattern):
    // 1) issues a session cookie (SID), 2) returns a CSRF token clients must echo in a header.
    app.get("/csrf-token", ctx -> {
      String sid = getOrSetSessionId(ctx);
      String token = newToken();
      csrfTokens.put(sid, token);
      ctx.json(Map.of("csrfToken", token));
    });

    // Example state-changing endpoint protected by CSRF + validation + rate limiting + CORS:
    app.post("/api/echo", ctx -> {
      requireCsrf(ctx);               // CSRF mitigation: must match cookie-bound token
      var payload = ctx.bodyAsClass(EchoPayload.class);

      // Input validation (allow-list, length) — rejects unexpected chars early.
      if (!isSafe(payload.message())) {
        ctx.status(HttpStatus.BAD_REQUEST).json(Map.of("error", "Invalid characters or length"));
        return;
      }

      // Business logic: echo JSON (no HTML rendering -> avoids reflected XSS vectors here)
      ctx.json(Map.of("echo", payload.message()));
    });

    app.start(8080);
  }

  // ---------- Models ----------
  public record EchoPayload(String message) {}

  // ---------- Helpers ----------
  /** Input validator for demo: limits size & allowed characters (mitigates XSS/injection surface). */
  private static boolean isSafe(String s) {
    return s != null && s.length() <= 200 && SAFE_TEXT.matcher(s).matches();
  }

  /**
   * Issues or returns a simple session identifier via cookie "SID".
   * We mark it HttpOnly+Secure for browser enforcement (L7 cookie safety).
   */
  private static String getOrSetSessionId(Context ctx) {
    String sid = ctx.cookie("SID");
    if (sid == null || sid.length() < 16) {
      sid = newToken();
      // HttpOnly + Secure (browser enforces; requires HTTPS in real deployments)
      ctx.cookie("SID", sid, 60 * 60, true, true);
    }
    return sid;
  }

  /** Generates URL-safe random tokens used for SID/CSRF. */
  private static String newToken() {
    byte[] b = new byte[16];
    RNG.nextBytes(b);
    return Base64.getUrlEncoder().withoutPadding().encodeToString(b);
  }

  /**
   * CSRF guard (double-submit cookie):
   *  - Client first calls GET /csrf-token -> receives CSRF in JSON and has SID cookie set.
   *  - For POST /api/echo client must send header X-CSRF-Token equal to server-stored token for its SID.
   *  - This breaks CSRF because an attacker’s site cannot read the token value (same-origin policy),
   *    yet must supply the correct header to succeed.
   */
  private static void requireCsrf(Context ctx) {
    String sid = getOrSetSessionId(ctx);
    String expected = csrfTokens.get(sid);
    String provided = ctx.header("X-CSRF-Token");
    if (expected == null || provided == null || !Objects.equals(expected, provided)) {
      throw new RuntimeException("CSRF token missing or invalid");
    }
  }

  /**
   * Simple sliding-window rate limiter (per IP):
   *  - Keeps timestamps for recent hits.
   *  - Drops old entries (outside window).
   *  - If remaining count >= max, respond 429 Too Many Requests.
   * Mitigates brute-force and application-layer DoS attempts.
   */
  private static void rateLimit(Context ctx, int max, long windowMs) {
    String ip = Optional.ofNullable(ctx.req().getRemoteAddr()).orElse("unknown");
    long now = Instant.now().toEpochMilli();
    var q = ipHits.computeIfAbsent(ip, k -> new ArrayDeque<>());

    // Remove timestamps older than the window
    while (!q.isEmpty() && (now - q.peekFirst()) > windowMs) q.pollFirst();

    if (q.size() >= max) {
      ctx.status(HttpStatus.TOO_MANY_REQUESTS).result("{\"error\":\"Too Many Requests\"}");
      // Short-circuit remaining handlers (Javalin trick for this tiny demo)
      ctx.result("");
      throw new HaltException();
    }
    q.addLast(now);
  }

  /** Lightweight sentinel exception used to stop handler chain. */
  private static class HaltException extends RuntimeException {}

  /**
   * Browser security headers (L7 hardening):
   *  - CSP: blocks inline scripts/3rd-party script loads -> mitigates XSS.
   *  - X-Frame-Options: DENY -> mitigates clickjacking.
   *  - X-Content-Type-Options: nosniff -> stops MIME sniffing attacks.
   *  - Referrer-Policy: same-origin -> reduces cross-site leakage of URLs/tokens.
   *  - HSTS: enforces HTTPS after first visit -> mitigates SSL-strip/downgrade.
   */
  private static void addSecurityHeaders(Context ctx) {
    ctx.header("Content-Security-Policy",
        "default-src 'none'; img-src 'self' data:; script-src 'self'; style-src 'self'; " +
        "connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'");
    ctx.header("X-Content-Type-Options", "nosniff");
    ctx.header("X-Frame-Options", "DENY");
    ctx.header("Referrer-Policy", "same-origin");
    ctx.header("Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload");
  }

  /**
   * CORS enforcement (L7 cross-origin control):
   *  - Only origins in ALLOWED_ORIGINS get ACAO and may send credentials.
   *  - Preflight from unapproved origins is rejected (403).
   *  This prevents malicious sites from making credentialed requests to our API.
   */
  private static void enforceCors(Context ctx) {
    String origin = ctx.header("Origin");
    if (origin != null && ALLOWED_ORIGINS.contains(origin)) {
      ctx.header("Access-Control-Allow-Origin", origin);
      ctx.header("Vary", "Origin");
      ctx.header("Access-Control-Allow-Headers", "Content-Type, X-CSRF-Token, Authorization");
      ctx.header("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS");
      ctx.header("Access-Control-Allow-Credentials", "true");
      if ("OPTIONS".equalsIgnoreCase(ctx.method())) {
        ctx.status(HttpStatus.OK).result("");
      }
    } else if ("OPTIONS".equalsIgnoreCase(ctx.method())) {
      ctx.status(HttpStatus.FORBIDDEN).result("");
    }
  }
}
