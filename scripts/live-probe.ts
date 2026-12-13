import net from "node:net";
import { lookup } from "node:dns/promises";
import { PQC_X25519_MLKEM768, SECP256R1, X25519 } from "../src/constants";
import { buildClientHello, parseTlsRecords } from "../src/tls-wire";
import type { ProbeSpec } from "../src/types";

const host = process.argv[2];
const mode = process.argv[3] ?? "A";

if (!host) {
  console.error("usage: bun run scripts/live-probe.ts <host> [A|B|C|D]");
  process.exit(2);
}

const specs: Record<string, ProbeSpec> = {
  A: {
    name: "A",
    groups: [PQC_X25519_MLKEM768, X25519, SECP256R1],
    shares: [PQC_X25519_MLKEM768, X25519],
  },
  B: {
    name: "B",
    groups: [X25519, PQC_X25519_MLKEM768, SECP256R1],
    shares: [X25519, PQC_X25519_MLKEM768],
  },
  C: {
    name: "C",
    groups: [PQC_X25519_MLKEM768],
    shares: [PQC_X25519_MLKEM768],
  },
  D: {
    name: "D",
    groups: [PQC_X25519_MLKEM768, X25519, SECP256R1],
    shares: [X25519],
    retryHrr: false,
  },
  E: {
    name: "E",
    groups: [X25519, PQC_X25519_MLKEM768, SECP256R1],
    shares: [X25519],
    retryHrr: false,
  },
};

const spec = specs[mode];
if (!spec) {
  console.error(`unknown mode: ${mode}`);
  process.exit(2);
}

const resolved = await lookup(host, { family: 4 }).catch(() => lookup(host));
console.error(`[probe] ${host} -> ${resolved.address} (${mode})`);
const socket = net.createConnection({ host: resolved.address, port: 443 });
let buffer = Buffer.alloc(0);
let finished = false;

function finish(outcome: unknown): void {
  if (finished) return;
  finished = true;
  console.log(host, resolved.address, mode, JSON.stringify(outcome));
  socket.destroy();
}

socket.setTimeout(5000);
socket.on("connect", () => {
  socket.write(buildClientHello(host, spec));
});
socket.on("data", (chunk) => {
  buffer = Buffer.concat([buffer, chunk]);
  const parsed = parseTlsRecords(new Uint8Array(buffer));
  if (!parsed.outcome) return;
  finish(parsed.outcome);
});
socket.on("timeout", () => {
  finish({ kind: "timeout" });
});
socket.on("error", (error) => {
  finish({ kind: "error", message: error.message });
});
socket.on("close", () => {
  finish({ kind: "closed" });
});
