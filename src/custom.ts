/**
 * Custom probe parameter parsing and validation.
 *
 * groups: ordered supported_groups list.
 * shares: key_share subset; must follow supported_groups order.
 */
import { hasShareFor } from "./tls-wire";
import type { ProbeSpec } from "./types";

export const MAX_CUSTOM_GROUPS = 8;
export const MAX_CUSTOM_SHARES = 4;
export const MAX_CUSTOM_HELLO_BYTES = 8192;

export interface CustomSpec {
  groups: number[];
  shares: number[];
}

export function parseGroupId(token: string): number | null {
  const value = token.trim().toLowerCase();
  if (!value) return null;

  let parsed: number;
  if (value.startsWith("0x")) {
    if (!/^0x[0-9a-f]{1,4}$/.test(value)) return null;
    parsed = Number.parseInt(value.slice(2), 16);
  } else {
    if (!/^\d{1,5}$/.test(value)) return null;
    parsed = Number.parseInt(value, 10);
  }

  if (!Number.isInteger(parsed) || parsed < 0 || parsed > 0xffff) return null;
  return parsed;
}

function parseList(value: string | null): number[] | string {
  if (value === null) return [];

  const tokens = value
    .split(",")
    .map((token) => token.trim())
    .filter(Boolean);
  const ids: number[] = [];

  for (const token of tokens) {
    const id = parseGroupId(token);
    if (id === null) return `invalid group id: ${token}`;
    if (ids.includes(id)) return `duplicate group id: 0x${id.toString(16)}`;
    ids.push(id);
  }

  return ids;
}

export function parseCustomSpec(
  groupsParam: string | null,
  sharesParam: string | null,
): { spec?: CustomSpec; error?: string } {
  if (groupsParam === null) return { error: "groups is required" };

  const groups = parseList(groupsParam);
  if (typeof groups === "string") return { error: groups };
  if (groups.length === 0) return { error: "select at least one group" };
  if (groups.length > MAX_CUSTOM_GROUPS) {
    return { error: `at most ${MAX_CUSTOM_GROUPS} groups` };
  }

  const shares = parseList(sharesParam);
  if (typeof shares === "string") return { error: shares };
  if (shares.length > MAX_CUSTOM_SHARES) {
    return { error: `at most ${MAX_CUSTOM_SHARES} key shares` };
  }

  const positions = new Map(groups.map((group, index) => [group, index]));
  let lastPosition = -1;

  for (const share of shares) {
    const position = positions.get(share);
    if (position === undefined) {
      return {
        error: `key share group 0x${share.toString(16)} is not in supported groups`,
      };
    }
    if (position <= lastPosition) {
      return { error: "key shares must follow supported_groups order" };
    }
    if (!hasShareFor(share)) {
      return {
        error: `no key share available for group 0x${share.toString(16)}`,
      };
    }
    lastPosition = position;
  }

  return { spec: { groups, shares } };
}

export function toProbeSpec(spec: CustomSpec): ProbeSpec {
  return {
    name: "custom",
    groups: spec.groups,
    shares: spec.shares,
    retryHrr: false,
  };
}
