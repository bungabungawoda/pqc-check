import {
  HRR_RANDOM_HEX,
  PQC_X25519_MLKEM768,
  SECP256R1,
  SECP256R1_MLKEM768,
  X25519,
} from "./constants";
import { MLKEM768_EK_B64, P256_PUB_B64, X25519_PUB_B64 } from "./keys";
import type { ProbeOutcome, ProbeSpec } from "./types";

const CIPHER_SUITES = [
  0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8,
];
const SIGALGS = [
  0x0804, 0x0403, 0x0805, 0x0503, 0x0806, 0x0603, 0x0807, 0x0808, 0x0401,
  0x0501, 0x0601,
];

const encoder = new TextEncoder();
const HRR_RANDOM = hex(HRR_RANDOM_HEX);
const MLKEM768_EK = b64(MLKEM768_EK_B64);
const X25519_PUB = b64(X25519_PUB_B64);
const P256_PUB = b64(P256_PUB_B64);
const PQC_SHARE = concat(MLKEM768_EK, X25519_PUB);

if (MLKEM768_EK.length !== 1184) {
  throw new Error(`bad ML-KEM-768 public key length: ${MLKEM768_EK.length}`);
}
if (X25519_PUB.length !== 32) {
  throw new Error(`bad X25519 public key length: ${X25519_PUB.length}`);
}
if (P256_PUB.length !== 65) {
  throw new Error(`bad P-256 public key length: ${P256_PUB.length}`);
}

function utf8(value: string): Uint8Array {
  return encoder.encode(value);
}

function u8(value: number): Uint8Array {
  return new Uint8Array([value & 0xff]);
}

function u16(value: number): Uint8Array {
  return new Uint8Array([(value >>> 8) & 0xff, value & 0xff]);
}

function u24(value: number): Uint8Array {
  return new Uint8Array([
    (value >>> 16) & 0xff,
    (value >>> 8) & 0xff,
    value & 0xff,
  ]);
}

export function concat(...parts: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const part of parts) total += part.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

function v8(bytes: Uint8Array): Uint8Array {
  return concat(u8(bytes.length), bytes);
}

function v16(bytes: Uint8Array): Uint8Array {
  return concat(u16(bytes.length), bytes);
}

function ext(type: number, body: Uint8Array): Uint8Array {
  return concat(u16(type), v16(body));
}

function randomBytes(length: number): Uint8Array {
  const out = new Uint8Array(length);
  crypto.getRandomValues(out);
  return out;
}

function hex(value: string): Uint8Array {
  if (value.length % 2 !== 0) throw new Error("hex string has odd length");
  const out = new Uint8Array(value.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(value.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function b64(value: string): Uint8Array {
  const binary = atob(value);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

function shareFor(group: number): Uint8Array | null {
  if (group === PQC_X25519_MLKEM768) return PQC_SHARE;
  if (group === X25519) return X25519_PUB;
  if (group === SECP256R1) return P256_PUB;
  return null;
}

export function hasShareFor(group: number | undefined): boolean {
  return group !== undefined && shareFor(group) !== null;
}

export function buildClientHello(host: string, spec: ProbeSpec): Uint8Array {
  const shareEntries = spec.shares.map((group) => {
    const key = shareFor(group);
    if (!key) {
      throw new Error(`no key share for group 0x${group.toString(16)}`);
    }
    return concat(u16(group), v16(key));
  });

  const extensions = concat(
    ext(0, v16(concat(u8(0), v16(utf8(host))))),
    ext(10, v16(concat(...spec.groups.map(u16)))),
    ext(13, v16(concat(...SIGALGS.map(u16)))),
    ext(43, v8(concat(u16(0x0304), u16(0x0303)))),
    ext(51, v16(concat(...shareEntries))),
    ext(16, v16(concat(v8(utf8("h2")), v8(utf8("http/1.1"))))),
    ext(11, v8(u8(0))),
    ext(35, new Uint8Array()),
    ext(0xff01, u8(0)),
    ext(45, v8(u8(1))),
    ext(50, v16(concat(...SIGALGS.map(u16)))),
    ext(5, concat(u8(1), u16(0), u16(0))),
    ext(18, new Uint8Array()),
  );

  const body = concat(
    u16(0x0303),
    randomBytes(32),
    v8(randomBytes(32)),
    u16(CIPHER_SUITES.length * 2),
    concat(...CIPHER_SUITES.map(u16)),
    u8(1),
    u8(0),
    v16(extensions),
  );

  const handshake = concat(u8(1), u24(body.length), body);
  return concat(u8(22), u16(0x0301), v16(handshake));
}

export function parseTlsRecords(buffer: Uint8Array): {
  outcome?: ProbeOutcome;
  rest: Uint8Array;
} {
  let offset = 0;

  while (buffer.length - offset >= 5) {
    const type = buffer[offset];
    const length = (buffer[offset + 3] << 8) | buffer[offset + 4];
    if (buffer.length - offset < 5 + length) break;

    const body = buffer.slice(offset + 5, offset + 5 + length);
    offset += 5 + length;

    if (type === 21) {
      return {
        outcome: {
          kind: "alert",
          alertLevel: body[0] ?? 0,
          alertDescription: body[1] ?? 0,
        },
        rest: buffer.slice(offset),
      };
    }

    if (type === 22) {
      const outcome = parseHandshake(body);
      if (outcome) return { outcome, rest: buffer.slice(offset) };
    }
  }

  return { rest: buffer.slice(offset) };
}

function parseHandshake(body: Uint8Array): ProbeOutcome | undefined {
  if (body.length < 4) return undefined;

  const type = body[0];
  const length = (body[1] << 16) | (body[2] << 8) | body[3];
  if (body.length < 4 + length) return undefined;
  if (type !== 2) return undefined;

  return parseServerHello(body.slice(4, 4 + length));
}

export function parseServerHello(message: Uint8Array): ProbeOutcome {
  if (message.length < 38) {
    return { kind: "error", message: "short ServerHello" };
  }

  const legacyVersion = (message[0] << 8) | message[1];
  const random = message.slice(2, 34);
  let offset = 34;

  const sessionIdLength = message[offset++];
  offset += sessionIdLength;
  if (offset + 3 > message.length) {
    return { kind: "error", message: "short ServerHello" };
  }

  const cipherSuite = (message[offset] << 8) | message[offset + 1];
  offset += 2;
  offset += 1;

  if (offset + 2 > message.length) {
    return { kind: "tls12", selectedVersion: legacyVersion, cipherSuite };
  }

  const extensionsLength = (message[offset] << 8) | message[offset + 1];
  offset += 2;
  if (offset + extensionsLength > message.length) {
    return { kind: "tls12", selectedVersion: legacyVersion, cipherSuite };
  }
  const extensionsEnd = Math.min(offset + extensionsLength, message.length);

  let selectedGroup: number | undefined;
  let selectedVersion: number | undefined;

  while (offset + 4 <= extensionsEnd) {
    const type = (message[offset] << 8) | message[offset + 1];
    const length = (message[offset + 2] << 8) | message[offset + 3];
    offset += 4;
    const data = message.slice(offset, offset + length);
    offset += length;

    if (type === 51 && data.length >= 2) {
      selectedGroup = (data[0] << 8) | data[1];
    }
    if (type === 43 && data.length >= 2) {
      selectedVersion = (data[0] << 8) | data[1];
    }
  }

  if (equalBytes(random, HRR_RANDOM)) {
    return { kind: "hrr", selectedGroup };
  }

  if (selectedVersion !== 0x0304) {
    return {
      kind: "tls12",
      selectedVersion: selectedVersion ?? legacyVersion,
      cipherSuite,
    };
  }

  if (selectedGroup === undefined) {
    return {
      kind: "error",
      message: "TLS 1.3 ServerHello without key_share",
      selectedVersion,
      cipherSuite,
    };
  }

  return { kind: "server_hello", selectedGroup, selectedVersion, cipherSuite };
}

function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

export function groupName(group: number | undefined): string | null {
  switch (group) {
    case PQC_X25519_MLKEM768:
      return "X25519MLKEM768";
    case SECP256R1_MLKEM768:
      return "SecP256r1MLKEM768";
    case X25519:
      return "X25519";
    case SECP256R1:
      return "secp256r1";
    default:
      return group === undefined ? null : `0x${group.toString(16)}`;
  }
}

export { HRR_RANDOM };
