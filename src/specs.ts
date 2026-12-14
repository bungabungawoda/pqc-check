/**
 * Standard A-E probe definitions shared by the Worker and live-probe script.
 */
import { PQC_X25519_MLKEM768, SECP256R1, X25519 } from "./constants";
import type { ProbeSpec } from "./types";

export const STANDARD_SPECS: Record<
  "A" | "B" | "C" | "D" | "E",
  ProbeSpec
> = {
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
