import { PQC_X25519_MLKEM768, SECP256R1_MLKEM768 } from "./constants";
import type { ProbeOutcome } from "./types";

export type Verdict =
  | "pqc_preferred"
  | "pqc_order_dependent"
  | "pqc_supported"
  | "pqc_supported_not_preferred"
  | "classical_only"
  | "tls13_unsupported"
  | "blocked"
  | "probe_failed";

export interface ProbeSet {
  A: ProbeOutcome;
  B: ProbeOutcome;
  C: ProbeOutcome;
  D: ProbeOutcome;
}

export function selectedGroup(outcome: ProbeOutcome): number | undefined {
  return outcome.kind === "server_hello" ? outcome.selectedGroup : undefined;
}

export function isPqcGroup(group: number | undefined): boolean {
  return group === PQC_X25519_MLKEM768 || group === SECP256R1_MLKEM768;
}

export function classify(results: ProbeSet): Verdict {
  const outcomes = [results.A, results.B, results.C, results.D];

  if (outcomes.every((outcome) => outcome.kind === "blocked")) {
    return "blocked";
  }

  if (results.A.kind === "tls12" && results.B.kind === "tls12") {
    return "tls13_unsupported";
  }

  if (
    outcomes.every(
      (outcome) =>
        outcome.kind === "error" ||
        outcome.kind === "timeout" ||
        outcome.kind === "closed",
    )
  ) {
    return "probe_failed";
  }

  const a = selectedGroup(results.A);
  const b = selectedGroup(results.B);
  const c = selectedGroup(results.C);
  const d = selectedGroup(results.D);
  const aOk = results.A.kind === "server_hello";
  const bOk = results.B.kind === "server_hello";

  if (aOk && bOk) {
    if (isPqcGroup(a) && isPqcGroup(b)) return "pqc_preferred";
    if (isPqcGroup(a) || isPqcGroup(b)) return "pqc_order_dependent";
    if (isPqcGroup(c)) return "pqc_supported_not_preferred";
    if (isPqcGroup(d)) return "pqc_supported";
    return "classical_only";
  }

  if (isPqcGroup(d) && !aOk && !bOk) return "pqc_preferred";
  if (isPqcGroup(a) || isPqcGroup(b) || isPqcGroup(c) || isPqcGroup(d)) {
    return "pqc_supported";
  }

  return "probe_failed";
}
