import { describe, expect, it } from "vitest";
import {
  HRR_RANDOM,
  buildClientHello,
  parseServerHello,
  parseTlsRecords,
} from "./tls-wire";
import { PQC_X25519_MLKEM768, SECP256R1, X25519 } from "./constants";
import type { ProbeSpec } from "./types";

function u16(bytes: Uint8Array, offset: number): number {
  return (bytes[offset] << 8) | bytes[offset + 1];
}

function u24(bytes: Uint8Array, offset: number): number {
  return (
    (bytes[offset] << 16) |
    (bytes[offset + 1] << 8) |
    bytes[offset + 2]
  );
}

function parseExtensions(body: Uint8Array): Map<number, Uint8Array> {
  let offset = 2 + 32;
  const sessionIdLength = body[offset++];
  offset += sessionIdLength;
  const cipherSuitesLength = u16(body, offset);
  offset += 2 + cipherSuitesLength;
  const compressionLength = body[offset++];
  offset += compressionLength;
  const extensionsLength = u16(body, offset);
  offset += 2;
  const end = offset + extensionsLength;

  const extensions = new Map<number, Uint8Array>();
  while (offset + 4 <= end) {
    const type = u16(body, offset);
    const length = u16(body, offset + 2);
    offset += 4;
    extensions.set(type, body.slice(offset, offset + length));
    offset += length;
  }
  return extensions;
}

function parseClientHello(hello: Uint8Array): Map<number, Uint8Array> {
  expect(hello[0]).toBe(22);
  expect(u16(hello, 1)).toBe(0x0301);
  expect(hello.length).toBe(5 + u16(hello, 3));
  expect(hello[5]).toBe(1);
  const handshakeLength = u24(hello, 6);
  expect(hello.length).toBe(5 + 4 + handshakeLength);
  return parseExtensions(hello.slice(9, 9 + handshakeLength));
}

function parseGroups(extension: Uint8Array): number[] {
  const length = u16(extension, 0);
  const groups: number[] = [];
  for (let offset = 2; offset < 2 + length; offset += 2) {
    groups.push(u16(extension, offset));
  }
  return groups;
}

function parseKeyShare(
  extension: Uint8Array,
): Array<{ group: number; length: number }> {
  const total = u16(extension, 0);
  const entries: Array<{ group: number; length: number }> = [];
  let offset = 2;
  while (offset < 2 + total) {
    const group = u16(extension, offset);
    const length = u16(extension, offset + 2);
    entries.push({ group, length });
    offset += 4 + length;
  }
  return entries;
}

function parseSni(extension: Uint8Array): string {
  const length = u16(extension, 3);
  return new TextDecoder().decode(extension.slice(5, 5 + length));
}

function spec(
  groups: number[],
  shares: number[],
): ProbeSpec {
  return { name: "test", groups, shares };
}

describe("buildClientHello", () => {
  it("builds the PQC-first probe", () => {
    const extensions = parseClientHello(
      buildClientHello(
        "example.com",
        spec(
          [PQC_X25519_MLKEM768, X25519, SECP256R1],
          [PQC_X25519_MLKEM768, X25519],
        ),
      ),
    );

    expect(parseSni(extensions.get(0)!)).toBe("example.com");
    expect(parseGroups(extensions.get(10)!)).toEqual([
      PQC_X25519_MLKEM768,
      X25519,
      SECP256R1,
    ]);
    expect(parseKeyShare(extensions.get(51)!)).toEqual([
      { group: PQC_X25519_MLKEM768, length: 1216 },
      { group: X25519, length: 32 },
    ]);
  });

  it("builds the reversed-order probe", () => {
    const extensions = parseClientHello(
      buildClientHello(
        "example.com",
        spec(
          [X25519, PQC_X25519_MLKEM768, SECP256R1],
          [X25519, PQC_X25519_MLKEM768],
        ),
      ),
    );

    expect(parseGroups(extensions.get(10)!)).toEqual([
      X25519,
      PQC_X25519_MLKEM768,
      SECP256R1,
    ]);
    expect(parseKeyShare(extensions.get(51)!)).toEqual([
      { group: X25519, length: 32 },
      { group: PQC_X25519_MLKEM768, length: 1216 },
    ]);
  });

  it("builds a PQC-only probe", () => {
    const extensions = parseClientHello(
      buildClientHello("example.com", spec([PQC_X25519_MLKEM768], [PQC_X25519_MLKEM768])),
    );

    expect(parseGroups(extensions.get(10)!)).toEqual([PQC_X25519_MLKEM768]);
    expect(parseKeyShare(extensions.get(51)!)).toEqual([
      { group: PQC_X25519_MLKEM768, length: 1216 },
    ]);
  });

  it("builds a P-256 fallback share", () => {
    const extensions = parseClientHello(
      buildClientHello(
        "example.com",
        spec([X25519, SECP256R1], [SECP256R1]),
      ),
    );

    expect(parseKeyShare(extensions.get(51)!)).toEqual([
      { group: SECP256R1, length: 65 },
    ]);
  });

  it("builds a PQC-last probe with only an X25519 share", () => {
    const extensions = parseClientHello(
      buildClientHello(
        "example.com",
        spec([X25519, PQC_X25519_MLKEM768, SECP256R1], [X25519]),
      ),
    );

    expect(parseGroups(extensions.get(10)!)).toEqual([
      X25519,
      PQC_X25519_MLKEM768,
      SECP256R1,
    ]);
    expect(parseKeyShare(extensions.get(51)!)).toEqual([
      { group: X25519, length: 32 },
    ]);
  });
});

function u8(value: number): Uint8Array {
  return new Uint8Array([value]);
}

function u16Bytes(value: number): Uint8Array {
  return new Uint8Array([(value >>> 8) & 0xff, value & 0xff]);
}

function concatBytes(...parts: Uint8Array[]): Uint8Array {
  const length = parts.reduce((sum, part) => sum + part.length, 0);
  const out = new Uint8Array(length);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

function serverHello(options: {
  group?: number;
  version: number;
  hrr?: boolean;
  extensions?: boolean;
}): Uint8Array {
  const extensions: Uint8Array[] = [];

  if (options.version === 0x0304) {
    extensions.push(concatBytes(u16Bytes(43), u16Bytes(2), u16Bytes(0x0304)));
  }
  if (options.group !== undefined) {
    extensions.push(
      concatBytes(u16Bytes(51), u16Bytes(2), u16Bytes(options.group)),
    );
  }

  const extensionBytes = concatBytes(...extensions);
  const withExtensions = options.extensions !== false;
  const extensionBlock = withExtensions
    ? concatBytes(u16Bytes(extensionBytes.length), extensionBytes)
    : new Uint8Array(0);

  return concatBytes(
    u16Bytes(0x0303),
    options.hrr ? HRR_RANDOM : new Uint8Array(32).fill(1),
    u8(32),
    new Uint8Array(32).fill(2),
    u16Bytes(0x1301),
    u8(0),
    extensionBlock,
  );
}

describe("parseServerHello", () => {
  it("reads the selected group from a TLS 1.3 ServerHello", () => {
    expect(
      parseServerHello(serverHello({ group: PQC_X25519_MLKEM768, version: 0x0304 })),
    ).toMatchObject({
      kind: "server_hello",
      selectedGroup: PQC_X25519_MLKEM768,
      selectedVersion: 0x0304,
    });
  });

  it("recognizes a HelloRetryRequest", () => {
    expect(
      parseServerHello(
        serverHello({ group: PQC_X25519_MLKEM768, version: 0x0304, hrr: true }),
      ),
    ).toMatchObject({
      kind: "hrr",
      selectedGroup: PQC_X25519_MLKEM768,
    });
  });

  it("recognizes TLS 1.2", () => {
    expect(parseServerHello(serverHello({ version: 0x0303 }))).toMatchObject({
      kind: "tls12",
      selectedVersion: 0x0303,
    });
  });

  it("recognizes a TLS 1.2 ServerHello without extensions", () => {
    expect(
      parseServerHello(serverHello({ version: 0x0303, extensions: false })),
    ).toMatchObject({
      kind: "tls12",
      selectedVersion: 0x0303,
      cipherSuite: 0x1301,
    });
  });
});

describe("parseTlsRecords", () => {
  it("reads a TLS alert", () => {
    const alert = new Uint8Array([21, 0x03, 0x03, 0, 2, 2, 40]);
    expect(parseTlsRecords(alert).outcome).toMatchObject({
      kind: "alert",
      alertLevel: 2,
      alertDescription: 40,
    });
  });
});
