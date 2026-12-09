export type Source = { n: number; citation: string };

export type Verdict = {
  vuln_class: string;
  endpoint: string;
  severity: string;
  title: string;
  claimed: boolean;
  verified: boolean;
  method: string;
  detail: string;
  state: "testing" | "done";
};

export type Finding = {
  vuln_class: string;
  endpoint: string;
  severity: string;
  title: string;
  method: string;
  detail: string;
};

export type SurfaceEndpoint = {
  method: string;
  path: string;
  status: number;
  auth: boolean;
  id_in_path: boolean;
  params: string[];
};

export type PlanStep = {
  vuln_class: string;
  endpoint: string;
  severity: string;
  title: string;
};

export type StageState = "idle" | "active" | "done";

export type Assessment = {
  base: string;
  stages: Record<"recon" | "plan" | "exploit", StageState>;
  stageMsg: Partial<Record<"recon" | "plan" | "exploit", string>>;
  surface?: { base: string; endpoints: SurfaceEndpoint[] };
  plan?: PlanStep[];
  verdictOrder: string[];
  verdicts: Record<string, Verdict>;
  findings: Finding[];
  summary?: { tested: number; verified: number };
  report?: { markdown: string; path: string | null };
};

export type ChatMessage = {
  id: string;
  role: "user" | "assistant";
  text: string;
  sources: Source[];
  mode?: "chat" | "pentest" | "pentest_needs_target";
  status?: string;
  assessment?: Assessment;
  refused?: string;
  error?: string;
  done: boolean;
};

export type SSEvent =
  | { type: "intent"; mode: ChatMessage["mode"]; target?: string; base?: string; note?: string; options?: Record<string, unknown> }
  | { type: "sources"; sources: Source[] }
  | { type: "token"; text: string }
  | { type: "status"; stage: string; message?: string; base?: string }
  | { type: "surface"; base: string; endpoints: SurfaceEndpoint[] }
  | { type: "plan"; steps: PlanStep[] }
  | { type: "objective"; state: string; vuln_class: string; endpoint: string; severity?: string; title?: string }
  | { type: "verdict"; vuln_class: string; endpoint: string; severity?: string; title?: string; claimed: boolean; verified: boolean; method: string; detail: string }
  | { type: "finding"; vuln_class: string; endpoint: string; severity: string; title: string; method: string; detail: string; stored?: boolean }
  | { type: "complete"; verified: number; tested: number; summary?: unknown }
  | { type: "report"; markdown: string; path: string | null }
  | { type: "refused"; message: string }
  | { type: "error"; message: string }
  | { type: "done" };
