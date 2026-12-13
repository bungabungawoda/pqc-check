import { connect } from "cloudflare:sockets";
import { PQC_X25519_MLKEM768, X25519 } from "./constants";
import { buildClientHello, hasShareFor, parseTlsRecords } from "./tls-wire";
import type { ProbeOutcome, ProbeSpec } from "./types";

export async function probe(
  host: string,
  spec: ProbeSpec,
): Promise<ProbeOutcome> {
  const first = await probeOnce(host, spec);

  if (
    first.kind === "hrr" &&
    first.selectedGroup !== undefined &&
    hasShareFor(first.selectedGroup)
  ) {
    return probeOnce(host, {
      name: `${spec.name}-hrr`,
      groups: spec.groups,
      shares: [first.selectedGroup],
    });
  }

  return first;
}

export async function probeOnce(
  host: string,
  spec: ProbeSpec,
  timeoutMs = 4000,
): Promise<ProbeOutcome> {
  const started = Date.now();
  let socket: ReturnType<typeof connect> | undefined;

  try {
    socket = connect({ hostname: host, port: 443 });
    await withTimeout(socket.opened, timeoutMs, "connect timeout");

    const writer = socket.writable.getWriter();
    await withTimeout(
      writer.write(buildClientHello(host, spec)),
      timeoutMs,
      "write timeout",
    );
    writer.releaseLock();

    const reader = socket.readable.getReader();
    const outcome = await withTimeout(
      readServerHello(reader),
      timeoutMs,
      "handshake timeout",
    );
    reader.releaseLock();

    return { ...outcome, latencyMs: Date.now() - started };
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);

    if (
      message.includes("cannot connect to the specified address") ||
      message.includes("disallowed")
    ) {
      return {
        kind: "blocked",
        message,
        latencyMs: Date.now() - started,
      };
    }

    if (message.includes("timeout")) {
      return {
        kind: "timeout",
        message,
        latencyMs: Date.now() - started,
      };
    }

    return {
      kind: "error",
      message,
      latencyMs: Date.now() - started,
    };
  } finally {
    if (socket) {
      try {
        // Do not await close(): a peer that stopped reading can leave the
        // close promise pending, which would hang the whole check.
        void socket.close().catch(() => {});
      } catch {
        // The socket may already be closed by the peer.
      }
    }
  }
}

async function readServerHello(
  reader: ReadableStreamDefaultReader<Uint8Array>,
): Promise<ProbeOutcome> {
  let buffer: Uint8Array = new Uint8Array(0);

  while (true) {
    const { value, done } = await reader.read();
    if (done) {
      return { kind: "closed", message: "socket closed before ServerHello" };
    }

    buffer = concatBytes(buffer, value);
    const parsed = parseTlsRecords(buffer);
    if (parsed.outcome) return parsed.outcome;
    buffer = parsed.rest;

    if (buffer.length > 65536) {
      return { kind: "error", message: "response too large" };
    }
  }
}

function withTimeout<T>(
  promise: Promise<T>,
  ms: number,
  label: string,
): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<T>((_, reject) => {
    timer = setTimeout(() => reject(new Error(label)), ms);
  });

  return Promise.race([promise, timeout]).finally(() => {
    if (timer !== undefined) clearTimeout(timer);
  });
}

function concatBytes(a: Uint8Array, b: Uint8Array): Uint8Array {
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}

export const PROBE_GROUPS = {
  pqc: PQC_X25519_MLKEM768,
  x25519: X25519,
} as const;
