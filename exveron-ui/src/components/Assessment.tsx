import { useState } from "react";
import {
  Check, X, Loader2, ChevronRight, Download, Copy, ShieldAlert,
  Radar, ListChecks, Crosshair, CheckCircle2,
} from "lucide-react";
import type { Assessment, Verdict } from "../lib/types";
import Markdown from "./Markdown";

const SEV: Record<string, { ring: string; text: string; bg: string; bar: string }> = {
  critical: { ring: "border-crit/40", text: "text-crit", bg: "bg-crit/15", bar: "bg-crit" },
  high: { ring: "border-high/40", text: "text-high", bg: "bg-high/15", bar: "bg-high" },
  medium: { ring: "border-med/40", text: "text-med", bg: "bg-med/15", bar: "bg-med" },
  low: { ring: "border-low/40", text: "text-low", bg: "bg-low/15", bar: "bg-low" },
  info: { ring: "border-info/40", text: "text-info", bg: "bg-info/15", bar: "bg-info" },
};
const sev = (s: string) => SEV[s] ?? SEV.info;

const STEPS = [
  { key: "recon", label: "Recon", icon: Radar },
  { key: "plan", label: "Plan", icon: ListChecks },
  { key: "exploit", label: "Exploit & verify", icon: Crosshair },
] as const;

export default function AssessmentView({ a }: { a: Assessment }) {
  const running = a.stages.exploit !== "done" && !a.report;
  return (
    <div className="overflow-hidden rounded-2xl border border-line2 bg-surface shadow-card">
      {/* header */}
      <div className="flex items-center gap-3 border-b border-line bg-surface2/80 px-4 py-3">
        <ShieldAlert size={16} className="text-brand" />
        <span className="text-sm font-semibold">Security assessment</span>
        <span className="truncate font-mono text-xs text-accent">{a.base}</span>
        <span className="ml-auto flex items-center gap-1.5 rounded-full border border-ok/30 bg-ok/10 px-2.5 py-1 text-2xs font-semibold text-ok">
          <Check size={11} /> IN SCOPE
        </span>
        {running ? (
          <span className="flex items-center gap-1.5 rounded-full border border-accent/30 bg-accent/10 px-2.5 py-1 text-2xs font-semibold text-accent">
            <Loader2 size={11} className="animate-spin" /> running
          </span>
        ) : (
          <span className="flex items-center gap-1.5 rounded-full border border-brand/30 bg-brand/10 px-2.5 py-1 text-2xs font-semibold text-brand">
            <CheckCircle2 size={11} /> complete
          </span>
        )}
      </div>

      <div className="p-4">
        {/* stepper */}
        <div className="mb-5 flex items-center">
          {STEPS.map((s, i) => {
            const st = a.stages[s.key];
            const Icon = s.icon;
            return (
              <div key={s.key} className="flex flex-1 items-center last:flex-none">
                <div className="flex items-center gap-2">
                  <div
                    className={[
                      "grid h-7 w-7 place-items-center rounded-full border transition",
                      st === "done"
                        ? "border-brand/50 bg-brand/15 text-brand"
                        : st === "active"
                        ? "border-accent/50 bg-accent/15 text-accent"
                        : "border-line2 bg-surface2 text-faint",
                    ].join(" ")}
                  >
                    {st === "active" ? (
                      <Loader2 size={13} className="animate-spin" />
                    ) : st === "done" ? (
                      <Check size={13} />
                    ) : (
                      <Icon size={13} />
                    )}
                  </div>
                  <div className="leading-tight">
                    <div className={st === "idle" ? "text-xs text-faint" : "text-xs font-medium text-ink"}>{s.label}</div>
                    {st === "active" && a.stageMsg[s.key] && (
                      <div className="text-2xs text-faint">{a.stageMsg[s.key]}</div>
                    )}
                  </div>
                </div>
                {i < STEPS.length - 1 && (
                  <div className={["mx-3 h-px flex-1", a.stages[STEPS[i + 1].key] !== "idle" ? "bg-brand/40" : "bg-line2"].join(" ")} />
                )}
              </div>
            );
          })}
        </div>

        {/* surface */}
        {a.surface && (
          <Collapsible title={`Attack surface — ${a.surface.endpoints.length} endpoint${a.surface.endpoints.length !== 1 ? "s" : ""}`}>
            <div className="max-h-56 overflow-auto px-3 pb-3 font-mono text-2xs text-muted">
              {a.surface.endpoints.map((e, i) => (
                <div key={i} className="whitespace-nowrap py-0.5">
                  <span className="text-faint">[{e.status}]</span> <span className="text-ink">{e.method}</span> {e.path}
                  {e.params.length > 0 && <span className="text-faint"> ?{e.params.join(",")}</span>}
                  {e.auth && <span className="ml-1.5 rounded bg-warn/15 px-1 text-warn">auth</span>}
                  {e.id_in_path && <span className="ml-1.5 rounded bg-accent/15 px-1 text-accent">id</span>}
                </div>
              ))}
            </div>
          </Collapsible>
        )}

        {/* plan */}
        {a.plan && a.plan.length > 0 && (
          <Collapsible title={`Attack plan — ${a.plan.length} objective${a.plan.length !== 1 ? "s" : ""}`} defaultOpen>
            <div className="flex flex-wrap gap-1.5 px-3 pb-3">
              {a.plan.map((s, i) => (
                <span key={i} className="rounded-md border border-line2 bg-surface2 px-2 py-1 font-mono text-2xs text-muted">
                  <span className={sev(s.severity).text}>{s.vuln_class}</span> · {s.endpoint}
                </span>
              ))}
            </div>
          </Collapsible>
        )}

        {/* verdicts */}
        {a.verdictOrder.length > 0 && (
          <>
            <SectionTitle>Exploitation &amp; verification</SectionTitle>
            <div className="flex flex-col gap-1.5">
              {a.verdictOrder.map((k) => (
                <VerdictRow key={k} v={a.verdicts[k]} />
              ))}
            </div>
          </>
        )}

        {/* findings */}
        {a.findings.length > 0 && (
          <>
            <SectionTitle>Verified findings</SectionTitle>
            <div className="flex flex-col gap-2">
              {a.findings.map((f, i) => {
                const c = sev(f.severity);
                return (
                  <div key={i} className={`animate-fade-up rounded-xl border ${c.ring} border-l-[3px] bg-surface2 p-3`}>
                    <div className="flex flex-wrap items-center gap-2">
                      <span className={`rounded px-1.5 py-0.5 text-2xs font-bold uppercase ${c.bg} ${c.text}`}>{f.severity}</span>
                      <span className="text-sm font-semibold">{f.title || f.vuln_class}</span>
                      <span className="ml-auto font-mono text-2xs text-brand">{f.method}</span>
                    </div>
                    {f.detail && <div className="mt-1.5 text-xs text-muted">{f.detail}</div>}
                    <div className="mt-1 font-mono text-2xs text-faint">{f.endpoint}</div>
                  </div>
                );
              })}
            </div>
          </>
        )}

        {/* summary */}
        {a.summary && (
          <div className="mt-4 border-t border-line pt-3 text-xs text-muted">
            Tested {a.summary.tested} objective{a.summary.tested !== 1 ? "s" : ""} ·{" "}
            <span className="font-semibold text-ok">
              {a.summary.verified} verified finding{a.summary.verified !== 1 ? "s" : ""}
            </span>{" "}
            — each independently exploit-verified.
          </div>
        )}

        {/* report */}
        {a.report && <Report markdown={a.report.markdown} path={a.report.path} />}
      </div>
    </div>
  );
}

function VerdictRow({ v }: { v: Verdict }) {
  const c = sev(v.severity);
  return (
    <div className="flex animate-fade-up items-center gap-3 rounded-xl border border-line bg-surface2 px-3 py-2">
      <span className={`shrink-0 rounded px-1.5 py-0.5 text-center font-mono text-2xs uppercase ${c.bg} ${c.text} min-w-[58px]`}>
        {v.vuln_class}
      </span>
      <span className="min-w-0 flex-1 truncate font-mono text-xs text-ink" title={v.endpoint}>
        {v.endpoint}
      </span>
      {v.state === "testing" ? (
        <span className="flex shrink-0 items-center gap-1.5 text-2xs text-faint">
          <Loader2 size={12} className="animate-spin" /> testing
        </span>
      ) : v.verified ? (
        <span className="flex shrink-0 items-center gap-1.5 text-2xs font-semibold text-ok" title={v.detail}>
          <Check size={13} /> verified · {v.method}
        </span>
      ) : v.claimed ? (
        <span className="flex shrink-0 items-center gap-1.5 text-2xs font-semibold text-warn" title={v.detail}>
          <X size={13} /> claimed · rejected
        </span>
      ) : (
        <span className="shrink-0 text-2xs text-faint">not found</span>
      )}
    </div>
  );
}

function Report({ markdown, path }: { markdown: string; path: string | null }) {
  const [copied, setCopied] = useState(false);
  const download = () => {
    const blob = new Blob([markdown], { type: "text/markdown" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = path ? path.split("/").pop()! : "exveron_report.md";
    a.click();
    URL.revokeObjectURL(url);
  };
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(markdown);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      /* clipboard unavailable */
    }
  };
  return (
    <div className="mt-3">
      <Collapsible title="Full report">
        <div className="border-t border-line px-4 py-3">
          <Markdown>{markdown}</Markdown>
        </div>
      </Collapsible>
      <div className="mt-2 flex gap-2">
        <button onClick={download} className="flex items-center gap-1.5 rounded-lg bg-brand px-3 py-1.5 text-xs font-semibold text-brand-ink transition hover:brightness-110">
          <Download size={13} /> Download report
        </button>
        <button onClick={copy} className="flex items-center gap-1.5 rounded-lg border border-line2 bg-surface2 px-3 py-1.5 text-xs text-muted transition hover:text-ink">
          <Copy size={13} /> {copied ? "Copied" : "Copy"}
        </button>
      </div>
    </div>
  );
}

function SectionTitle({ children }: { children: React.ReactNode }) {
  return <div className="mb-2 mt-4 text-2xs font-semibold uppercase tracking-wider text-faint">{children}</div>;
}

function Collapsible({ title, children, defaultOpen = false }: { title: string; children: React.ReactNode; defaultOpen?: boolean }) {
  const [open, setOpen] = useState(defaultOpen);
  return (
    <div className="my-2 overflow-hidden rounded-xl border border-line bg-surface2/60">
      <button onClick={() => setOpen((o) => !o)} className="flex w-full items-center gap-2 px-3 py-2 text-left text-xs text-muted transition hover:text-ink">
        <ChevronRight size={14} className={`transition ${open ? "rotate-90" : ""}`} />
        {title}
      </button>
      {open && children}
    </div>
  );
}
