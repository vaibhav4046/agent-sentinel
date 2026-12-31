/**
 * Agent Sentinel Cloudflare Workers Edge Gateway
 *
 * Responsibilities:
 * 1. Serves the static React console via Workers Static Assets (`env.ASSETS`).
 * 2. Proxies `/mcp` (Streamable HTTP MCP) and `/api/*` to the upstream Agent Sentinel
 *    engine over a Cloudflare Tunnel (`env.UPSTREAM_ORIGIN`).
 * 3. Enforces bounded per-client edge rate limiting and Bearer token verification.
 * 4. Emits structured JSON observability logs without leaking raw upstream errors.
 */

export interface AssetsFetcher {
  fetch(input: Request | string, init?: RequestInit): Promise<Response>;
}

export interface Env {
  ASSETS: AssetsFetcher;
  UPSTREAM_ORIGIN: string;
  RATE_LIMIT_MAX_PER_MIN: string;
  REQUIRE_AUTH: string;
  SENTINEL_BEARER_TOKEN?: string;
}

interface RateBucket {
  count: number;
  resetAtMs: number;
}

// Bounded isolate-local sliding window; upgrade to Durable Object / Workers Rate Limiting binding in multi-PoP prod.
const MAX_RATE_BUCKETS = 4096;
const rateBuckets = new Map<string, RateBucket>();

function pruneRateBuckets(nowMs: number): void {
  for (const [k, v] of rateBuckets.entries()) {
    if (nowMs >= v.resetAtMs) {
      rateBuckets.delete(k);
    }
  }
  while (rateBuckets.size >= MAX_RATE_BUCKETS) {
    const oldestKey = rateBuckets.keys().next().value;
    if (oldestKey === undefined) break;
    rateBuckets.delete(oldestKey);
  }
}

function checkRateLimit(clientKey: string, limitPerMin: number, nowMs: number): { allowed: boolean; remaining: number } {
  const existing = rateBuckets.get(clientKey);
  if (!existing || nowMs >= existing.resetAtMs) {
    if (rateBuckets.size >= MAX_RATE_BUCKETS) {
      pruneRateBuckets(nowMs);
    }
    rateBuckets.set(clientKey, { count: 1, resetAtMs: nowMs + 60_000 });
    return { allowed: true, remaining: Math.max(0, limitPerMin - 1) };
  }
  if (existing.count >= limitPerMin) {
    return { allowed: false, remaining: 0 };
  }
  existing.count += 1;
  return { allowed: true, remaining: Math.max(0, limitPerMin - existing.count) };
}

function constantTimeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

function verifyOAuthOrBearer(request: Request, env: Env): { ok: boolean; reason?: string } {
  if (env.REQUIRE_AUTH !== "true") {
    return { ok: true };
  }
  const authHeader = request.headers.get("Authorization") ?? "";
  if (!authHeader.startsWith("Bearer ")) {
    return { ok: false, reason: "Missing Bearer token" };
  }
  const presented = authHeader.slice("Bearer ".length).trim();
  const expected = env.SENTINEL_BEARER_TOKEN ?? "";
  if (!expected || !constantTimeEqual(presented, expected)) {
    return { ok: false, reason: "Invalid Bearer token" };
  }
  return { ok: true };
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const startMs = Date.now();
    const url = new URL(request.url);
    const isBackendRoute = url.pathname.startsWith("/api/") || url.pathname === "/mcp" || url.pathname.startsWith("/mcp/");

    if (!isBackendRoute) {
      return env.ASSETS.fetch(request);
    }

    const clientIp =
      request.headers.get("CF-Connecting-IP") ??
      request.headers.get("X-Forwarded-For")?.split(",")[0]?.trim() ??
      "unknown-client";
    const limit = Number.parseInt(env.RATE_LIMIT_MAX_PER_MIN || "120", 10) || 120;
    const rl = checkRateLimit(clientIp, limit, startMs);

    if (!rl.allowed) {
      console.log(
        JSON.stringify({
          event: "edge_rate_limited",
          path: url.pathname,
          client_ip: clientIp,
          limit_per_min: limit,
        })
      );
      return new Response(
        JSON.stringify({ error: "rate_limit_exceeded", retry_after_seconds: 60 }),
        {
          status: 429,
          headers: {
            "Content-Type": "application/json",
            "Retry-After": "60",
          },
        }
      );
    }

    const authCheck = verifyOAuthOrBearer(request, env);
    if (!authCheck.ok) {
      console.log(
        JSON.stringify({
          event: "edge_auth_rejected",
          path: url.pathname,
          reason: authCheck.reason,
        })
      );
      return new Response(JSON.stringify({ error: "unauthorized", detail: authCheck.reason }), {
        status: 401,
        headers: {
          "Content-Type": "application/json",
          "WWW-Authenticate": 'Bearer realm="agent-sentinel"',
        },
      });
    }

    const upstreamBase = (env.UPSTREAM_ORIGIN || "http://127.0.0.1:8000").replace(/\/+$/, "");
    const targetUrl = `${upstreamBase}${url.pathname}${url.search}`;

    const forwardHeaders = new Headers(request.headers);
    forwardHeaders.set("X-Forwarded-Proto", url.protocol.replace(":", ""));
    forwardHeaders.set("X-Sentinel-Edge", "cloudflare-worker");

    const init: RequestInit = {
      method: request.method,
      headers: forwardHeaders,
    };
    if (request.method !== "GET" && request.method !== "HEAD") {
      init.body = request.body;
    }

    try {
      const upstreamResp = await fetch(targetUrl, init);
      const respHeaders = new Headers(upstreamResp.headers);
      respHeaders.set("X-RateLimit-Remaining", String(rl.remaining));

      console.log(
        JSON.stringify({
          event: "edge_proxy_ok",
          method: request.method,
          path: url.pathname,
          status: upstreamResp.status,
          latency_ms: Date.now() - startMs,
        })
      );

      return new Response(upstreamResp.body, {
        status: upstreamResp.status,
        statusText: upstreamResp.statusText,
        headers: respHeaders,
      });
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      console.log(
        JSON.stringify({
          event: "edge_upstream_error",
          path: url.pathname,
          error: message,
        })
      );
      // Fail-closed 503 without leaking internal upstream socket/host errors
      return new Response(
        JSON.stringify({
          error: "upstream_unreachable",
          fail_safe: "FAIL_CLOSED",
        }),
        {
          status: 503,
          headers: { "Content-Type": "application/json" },
        }
      );
    }
  },
};
