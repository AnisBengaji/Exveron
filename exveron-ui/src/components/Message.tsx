import { Loader2, AlertTriangle } from "lucide-react";
import type { ChatMessage } from "../lib/types";
import Markdown from "./Markdown";
import AssessmentView from "./Assessment";
import Logo from "./Logo";

export default function Message({ m }: { m: ChatMessage }) {
  if (m.role === "user") {
    return (
      <div className="flex justify-end animate-fade-up">
        <div className="max-w-[80%] whitespace-pre-wrap rounded-2xl rounded-br-md border border-line2 bg-surface2 px-4 py-2.5 text-[15px] text-ink">
          {m.text}
        </div>
      </div>
    );
  }

  const working = !m.done && !m.text && !m.assessment && !m.refused && !m.error;

  return (
    <div className="flex gap-3.5 animate-fade-up">
      <Logo size={32} className="mt-0.5 shrink-0 rounded-[9px]" />
      <div className="min-w-0 flex-1 space-y-3 pt-0.5">
        {working && (
          <div className="flex items-center gap-2 text-sm text-muted">
            <Loader2 size={15} className="animate-spin text-brand" />
            {m.status || "thinking…"}
          </div>
        )}

        {m.assessment && <AssessmentView a={m.assessment} />}

        {m.refused && (
          <div className="flex items-start gap-2.5 rounded-xl border border-crit/40 bg-crit/10 px-3.5 py-3 text-sm text-ink">
            <AlertTriangle size={16} className="mt-0.5 shrink-0 text-crit" />
            <span>{m.refused}</span>
          </div>
        )}

        {m.text && (
          <div>
            <Markdown>{m.text}</Markdown>
            {!m.done && <span className="caret align-text-bottom" />}
          </div>
        )}

        {m.sources.length > 0 && (
          <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
            <span className="text-2xs font-medium text-faint">Sources</span>
            {m.sources.map((s) => (
              <span
                key={s.n}
                title={s.citation}
                className="max-w-[260px] truncate rounded-md border border-line2 bg-surface2 px-2 py-1 font-mono text-2xs text-muted"
              >
                [{s.n}] {s.citation}
              </span>
            ))}
          </div>
        )}

        {m.error && (
          <div className="rounded-xl border border-crit/40 bg-crit/10 px-3.5 py-2.5 text-sm text-crit">{m.error}</div>
        )}
      </div>
    </div>
  );
}
