import {
  classify,
  hrrPrefersPqc,
  isPqcGroup,
  selectedGroup,
  strictPqcPreference,
} from "./classify";
import {
  MAX_CUSTOM_HELLO_BYTES,
  parseCustomSpec,
  toProbeSpec,
} from "./custom";
import { normalizeHost } from "./host";
import { probe, probeOnce } from "./probe";
import { STANDARD_SPECS as SPECS } from "./specs";
import { buildClientHello, groupName, hasShareFor } from "./tls-wire";
import type { ProbeOutcome } from "./types";

interface Env {
  ASSETS: Fetcher;
}

const rateBuckets = new Map<string, { count: number; resetAt: number }>();
const PROBE_VERSION = "3";

export default {
  async fetch(
    request: Request,
    env: Env,
    ctx: ExecutionContext,
  ): Promise<Response> {
    const url = new URL(request.url);

    if (!url.pathname.startsWith("/api/")) {
      return env.ASSETS.fetch(request);
    }

    try {
      return await handleApi(request, url, ctx);
    } catch (error) {
      return json(
        {
          error: "internal error",
          message: error instanceof Error ? error.message : String(error),
        },
        500,
      );
    }
  },
};

async function handleApi(
  request: Request,
  url: URL,
  ctx: ExecutionContext,
): Promise<Response> {
    if (url.pathname !== "/api/check") {
      return json({ error: "not found" }, 404);
    }

    if (request.method !== "GET") {
      return json({ error: "method not allowed" }, 405);
    }

    const ip = request.headers.get("CF-Connecting-IP") ?? "unknown";
    if (!allowRequest(ip)) {
      return json(
        { error: "rate limited; try again in a minute" },
        429,
        { "Retry-After": "60" },
      );
    }

    const host = normalizeHost(url.searchParams.get("host") ?? "");
    if (!host) {
      return json(
        { error: "invalid host; use a public domain name such as example.com" },
        400,
      );
    }

    if (
      url.searchParams.get("groups") !== null ||
      url.searchParams.get("mode") === "custom"
    ) {
      return handleCustomCheck(url, host, ctx);
    }

    const cache = caches.default;
    const cacheKey = new Request(
      `https://pqc-check.example/api/check?host=${encodeURIComponent(host)}&v=${PROBE_VERSION}`,
    );
    const cached = await cache.match(cacheKey);
    if (cached) return cached;

    const started = Date.now();
    const [A, B, C, D, E] = await Promise.all([
      probe(host, SPECS.A),
      probe(host, SPECS.B),
      probe(host, SPECS.C),
      probe(host, SPECS.D),
      probe(host, SPECS.E),
    ]);

    const results = { A, B, C, D, E };
    const verdict = classify(results);
    const outcomes = [A, B, C, D, E];
    const pqcSupported = outcomes.some((outcome) =>
      isPqcGroup(selectedGroup(outcome)),
    );
    const tls13 = outcomes.some(
      (outcome) => outcome.kind === "server_hello" || outcome.kind === "hrr",
    );
    const ttl = verdict === "probe_failed" ? 300 : 3600;

    const response = json(
      {
        host,
        mode: "standard",
        verdict,
        pqc_supported: pqcSupported,
        strict_pqc_preference: strictPqcPreference(results),
        hrr_prefers_pqc: hrrPrefersPqc(results),
        tls13,
        selected: {
          A: selectedLabel(A),
          B: selectedLabel(B),
          C: selectedLabel(C),
          D: selectedLabel(D),
          E: selectedLabel(E),
        },
        probes: results,
        checked_at: new Date().toISOString(),
        latency_ms: Date.now() - started,
        probe_version: PROBE_VERSION,
      },
      200,
      { "Cache-Control": `public, max-age=${ttl}` },
    );

    ctx.waitUntil(cache.put(cacheKey, response.clone()));
    return response;
}

async function handleCustomCheck(
  url: URL,
  host: string,
  ctx: ExecutionContext,
): Promise<Response> {
  const parsed = parseCustomSpec(
    url.searchParams.get("groups"),
    url.searchParams.get("shares"),
  );
  if (parsed.error || !parsed.spec) {
    return json({ error: parsed.error ?? "invalid custom spec" }, 400);
  }

  const spec = toProbeSpec(parsed.spec);
  const helloBytes = buildClientHello(host, spec).length;
  if (helloBytes > MAX_CUSTOM_HELLO_BYTES) {
    return json(
      {
        error: `ClientHello would be ${helloBytes} bytes; limit is ${MAX_CUSTOM_HELLO_BYTES}`,
      },
      400,
    );
  }

  const cache = caches.default;
  const cacheKey = new Request(
    `https://pqc-check.example/api/check?host=${encodeURIComponent(host)}` +
      `&mode=custom&groups=${spec.groups.join(",")}&shares=${spec.shares.join(",")}` +
      `&v=${PROBE_VERSION}`,
  );
  const cached = await cache.match(cacheKey);
  if (cached) return cached;

  const started = Date.now();
  const first = await probeOnce(host, spec);

  let retry: ProbeOutcome | null = null;
  if (
    first.kind === "hrr" &&
    first.selectedGroup !== undefined &&
    spec.groups.includes(first.selectedGroup) &&
    hasShareFor(first.selectedGroup)
  ) {
    retry = await probeOnce(host, {
      name: "custom-hrr",
      groups: spec.groups,
      shares: [first.selectedGroup],
    });
  }

  const ttl =
    isTransientOutcome(first) && (!retry || isTransientOutcome(retry))
      ? 300
      : 3600;
  const response = json(
    {
      host,
      mode: "custom",
      groups: spec.groups,
      shares: spec.shares,
      hello_bytes: helloBytes,
      first,
      retry,
      checked_at: new Date().toISOString(),
      latency_ms: Date.now() - started,
      probe_version: PROBE_VERSION,
    },
    200,
    { "Cache-Control": `public, max-age=${ttl}` },
  );

  ctx.waitUntil(cache.put(cacheKey, response.clone()));
  return response;
}

function isTransientOutcome(outcome: ProbeOutcome): boolean {
  return (
    outcome.kind === "error" ||
    outcome.kind === "timeout" ||
    outcome.kind === "closed"
  );
}

function json(
  body: unknown,
  status = 200,
  headers: Record<string, string> = {},
): Response {
  return new Response(JSON.stringify(body, null, 2), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      ...headers,
    },
  });
}

function allowRequest(ip: string): boolean {
  const now = Date.now();
  const bucket = rateBuckets.get(ip);

  if (!bucket || now >= bucket.resetAt) {
    rateBuckets.set(ip, { count: 1, resetAt: now + 60_000 });
    return true;
  }

  if (bucket.count >= 20) return false;
  bucket.count += 1;
  return true;
}

function selectedLabel(outcome: ProbeOutcome): string | null {
  if (outcome.kind === "hrr") {
    return outcome.selectedGroup === undefined
      ? "hrr"
      : `hrr:${groupName(outcome.selectedGroup)}`;
  }

  const group = selectedGroup(outcome);
  if (group !== undefined) return groupName(group);

  switch (outcome.kind) {
    case "tls12":
      return "tls1.2";
    case "alert":
      return `alert:${outcome.alertDescription ?? "?"}`;
    case "timeout":
      return "timeout";
    case "blocked":
      return "blocked";
    case "closed":
      return "closed";
    case "error":
      return "error";
    default:
      return null;
  }
}
