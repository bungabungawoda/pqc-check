import { describe, expect, it } from "vitest";
import {
  MAX_CUSTOM_GROUPS,
  MAX_CUSTOM_SHARES,
  parseCustomSpec,
  parseGroupId,
} from "./custom";
import { PQC_X25519_MLKEM768, SECP256R1, X25519 } from "./constants";

describe("parseGroupId", () => {
  it("parses hex and decimal ids", () => {
    expect(parseGroupId("0x11ec")).toBe(PQC_X25519_MLKEM768);
    expect(parseGroupId("0X11EC")).toBe(PQC_X25519_MLKEM768);
    expect(parseGroupId("4588")).toBe(PQC_X25519_MLKEM768);
  });

  it("rejects invalid ids", () => {
    expect(parseGroupId("")).toBeNull();
    expect(parseGroupId("0x")).toBeNull();
    expect(parseGroupId("0x10000")).toBeNull();
    expect(parseGroupId("65536")).toBeNull();
    expect(parseGroupId("hello")).toBeNull();
  });
});

describe("parseCustomSpec", () => {
  it("accepts a valid ordered spec", () => {
    const result = parseCustomSpec(
      "0x11ec,0x001d,0x0017",
      "0x11ec,0x001d",
    );
    expect(result.error).toBeUndefined();
    expect(result.spec).toEqual({
      groups: [PQC_X25519_MLKEM768, X25519, SECP256R1],
      shares: [PQC_X25519_MLKEM768, X25519],
    });
  });

  it("accepts an empty key share list", () => {
    const result = parseCustomSpec("0x11ec,0x001d", "");
    expect(result.spec?.shares).toEqual([]);
  });

  it("requires at least one group", () => {
    expect(parseCustomSpec("", "").error).toContain("at least one");
  });

  it("rejects duplicate groups", () => {
    expect(parseCustomSpec("0x11ec,0x11ec", "").error).toContain("duplicate");
  });

  it("rejects a share outside supported groups", () => {
    expect(parseCustomSpec("0x11ec", "0x001d").error).toContain(
      "not in supported groups",
    );
  });

  it("rejects shares in a different order", () => {
    expect(
      parseCustomSpec("0x001d,0x11ec", "0x11ec,0x001d").error,
    ).toContain("order");
  });

  it("rejects groups without a usable public key", () => {
    expect(parseCustomSpec("0x11eb", "0x11eb").error).toContain(
      "no key share available",
    );
  });

  it("enforces the group limit", () => {
    const groups = Array.from(
      { length: MAX_CUSTOM_GROUPS + 1 },
      (_, index) => `0x${(index + 1).toString(16)}`,
    ).join(",");
    expect(parseCustomSpec(groups, "").error).toContain("at most");
  });

  it("enforces the share limit", () => {
    const shares = Array.from(
      { length: MAX_CUSTOM_SHARES + 1 },
      (_, index) => `0x${(index + 1).toString(16)}`,
    ).join(",");
    const groups = Array.from(
      { length: MAX_CUSTOM_SHARES + 1 },
      (_, index) => `0x${(index + 1).toString(16)}`,
    ).join(",");
    expect(parseCustomSpec(groups, shares).error).toContain("at most");
  });
});
