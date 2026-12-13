export interface ProbeSpec {
  name: string;
  groups: number[];
  shares: number[];
  retryHrr?: boolean;
}

export type ProbeKind =
  | "server_hello"
  | "hrr"
  | "tls12"
  | "alert"
  | "closed"
  | "timeout"
  | "blocked"
  | "error";

export interface ProbeOutcome {
  kind: ProbeKind;
  selectedGroup?: number;
  selectedVersion?: number;
  cipherSuite?: number;
  alertLevel?: number;
  alertDescription?: number;
  message?: string;
  latencyMs?: number;
}
