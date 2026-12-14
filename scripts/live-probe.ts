import net from "node:net";
import { lookup } from "node:dns/promises";
import { STANDARD_SPECS } from "../src/specs";
import { buildClientHello, parseTlsRecords } from "../src/tls-wire";

const host = process.argv[2];
const mode = process.argv[3] ?? "A";

if (!host) {
  console.error("usage: bun run scripts/live-probe.ts <host> [A|B|C|D|E]");
  process.exit(2);
}

const spec = STANDARD_SPECS[mode as keyof typeof STANDARD_SPECS];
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
