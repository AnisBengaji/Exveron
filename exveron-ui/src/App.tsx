import { useEffect, useRef, useState } from "react";
import Sidebar from "./components/Sidebar";
import Logo from "./components/Logo";
import Welcome from "./components/Welcome";
import Composer from "./components/Composer";
import Message from "./components/Message";
import { fetchConfig, streamMessage, type AppConfig, type Turn } from "./lib/stream";
import type { Assessment, ChatMessage, SSEvent, Verdict } from "./lib/types";

const uid = () => Math.random().toString(36).slice(2);

function newAssessment(base: string): Assessment {
  return {
    base,
    stages: { recon: "active", plan: "idle", exploit: "idle" },
    stageMsg: {},
    verdictOrder: [],
    verdicts: {},
    findings: [],
  };
}

function withAssess(m: ChatMessage, fn: (a: Assessment) => Assessment): ChatMessage {
  if (!m.assessment) return m;
  return { ...m, assessment: fn(m.assessment) };
}

function applyEvent(m: ChatMessage, ev: SSEvent): ChatMessage {
  switch (ev.type) {
    case "intent":
      return {
        ...m,
        mode: ev.mode,
        status: ev.mode === "chat" ? "searching the knowledge base…" : m.status,
        assessment:
          ev.mode === "pentest" && ev.base && ev.note === "in scope"
            ? newAssessment(ev.base)
            : m.assessment,
      };

    case "status":
      if (m.assessment) {
        const stage = ev.stage as "recon" | "plan" | "exploit";
        return withAssess(m, (a) => ({
          ...a,
          stages: { ...a.stages, [stage]: "active" },
          stageMsg: { ...a.stageMsg, [stage]: ev.message },
        }));
      }
      return { ...m, status: ev.message || ev.stage };

    case "sources":
      return { ...m, sources: ev.sources, status: "writing answer…" };

    case "token":
      return { ...m, text: m.text + ev.text, status: undefined };

    case "surface":
      return withAssess(m, (a) => ({
        ...a,
        surface: { base: ev.base, endpoints: ev.endpoints },
        stages: { ...a.stages, recon: "done" },
      }));

    case "plan":
      return withAssess(m, (a) => ({
        ...a,
        plan: ev.steps,
        stages: { ...a.stages, recon: "done", plan: "done", exploit: "active" },
      }));

    case "objective": {
      const key = `${ev.vuln_class}|${ev.endpoint}`;
      return withAssess(m, (a) => {
        if (a.verdicts[key]) return a;
        const v: Verdict = {
          vuln_class: ev.vuln_class,
          endpoint: ev.endpoint,
          severity: ev.severity || "medium",
          title: ev.title || "",
          claimed: false,
          verified: false,
          method: "",
          detail: "",
          state: "testing",
        };
        return { ...a, verdictOrder: [...a.verdictOrder, key], verdicts: { ...a.verdicts, [key]: v } };
      });
    }

    case "verdict": {
      const key = `${ev.vuln_class}|${ev.endpoint}`;
      return withAssess(m, (a) => {
        const order = a.verdicts[key] ? a.verdictOrder : [...a.verdictOrder, key];
        const v: Verdict = {
          vuln_class: ev.vuln_class,
          endpoint: ev.endpoint,
          severity: ev.severity || a.verdicts[key]?.severity || "medium",
          title: ev.title || a.verdicts[key]?.title || "",
          claimed: ev.claimed,
          verified: ev.verified,
          method: ev.method,
          detail: ev.detail,
          state: "done",
        };
        return { ...a, verdictOrder: order, verdicts: { ...a.verdicts, [key]: v } };
      });
    }

    case "finding":
      return withAssess(m, (a) => ({
        ...a,
        findings: [
          ...a.findings,
          {
            vuln_class: ev.vuln_class,
            endpoint: ev.endpoint,
            severity: ev.severity,
            title: ev.title,
            method: ev.method,
            detail: ev.detail,
          },
        ],
      }));

    case "complete":
      return withAssess(m, (a) => ({
        ...a,
        summary: { tested: ev.tested, verified: ev.verified },
        stages: { ...a.stages, exploit: "done" },
      }));

    case "report":
      return withAssess(m, (a) => ({
        ...a,
        report: { markdown: ev.markdown, path: ev.path },
        stages: { ...a.stages, exploit: "done" },
      }));

    case "refused":
      return { ...m, refused: ev.message, status: undefined };

    case "error":
      return { ...m, error: ev.message, status: undefined };

    case "done":
      return m;
  }
}

export default function App() {
  const [config, setConfig] = useState<AppConfig | null>(null);
  const [messages, setMessages] = useState<ChatMessage[]>([]);
  const [live, setLive] = useState<ChatMessage | null>(null);
  const [input, setInput] = useState("");
  const [streaming, setStreaming] = useState(false);

  const draft = useRef<ChatMessage | null>(null);
  const aborter = useRef<AbortController | null>(null);
  const scroller = useRef<HTMLDivElement>(null);

  useEffect(() => {
    fetchConfig().then(setConfig);
  }, []);

  useEffect(() => {
    const el = scroller.current;
    if (el) el.scrollTop = el.scrollHeight;
  }, [messages, live]);

  const send = async () => {
    const text = input.trim();
    if (!text || streaming) return;

    const userMsg: ChatMessage = { id: uid(), role: "user", text, sources: [], done: true };
    const history: Turn[] = [...messages, userMsg].map((m) => ({ role: m.role, content: m.text }));
    setMessages((prev) => [...prev, userMsg]);
    setInput("");

    const assistant: ChatMessage = { id: uid(), role: "assistant", text: "", sources: [], done: false };
    draft.current = assistant;
    setLive(assistant);
    setStreaming(true);

    aborter.current = new AbortController();
    try {
      await streamMessage(
        history,
        (ev) => {
          draft.current = applyEvent(draft.current!, ev);
          setLive(draft.current);
        },
        aborter.current.signal
      );
    } catch (e: any) {
      if (e?.name !== "AbortError" && draft.current) {
        draft.current = { ...draft.current, error: `Connection error: ${e?.message ?? e}` };
        setLive(draft.current);
      }
    } finally {
      if (draft.current) {
        const final = { ...draft.current, done: true };
        setMessages((prev) => [...prev, final]);
      }
      draft.current = null;
      setLive(null);
      setStreaming(false);
    }
  };

  const stop = () => aborter.current?.abort();
  const reset = () => {
    if (streaming) stop();
    setMessages([]);
    setLive(null);
  };
  const pick = (q: string) => setInput(q);

  const thread = live ? [...messages, live] : messages;
  const empty = thread.length === 0;

  return (
    <div className="flex h-full">
      <Sidebar config={config} onNew={reset} onExample={pick} />

      <main className="flex min-w-0 flex-1 flex-col">
        <header className="flex h-14 items-center gap-2 border-b border-line bg-surface/50 px-5 backdrop-blur md:px-6">
          <div className="md:hidden flex items-center gap-2">
            <Logo size={28} className="rounded-lg" />
            <span className="font-semibold">Exveron</span>
          </div>
          <div className="ml-auto flex items-center gap-2 text-2xs text-faint">
            <span className="font-mono">{config?.model ?? ""}</span>
          </div>
        </header>

        <div ref={scroller} className="flex-1 overflow-y-auto">
          {empty ? (
            <Welcome onPick={pick} />
          ) : (
            <div className="mx-auto max-w-3xl space-y-7 px-4 py-7 md:px-6">
              {thread.map((m) => (
                <Message key={m.id} m={m} />
              ))}
            </div>
          )}
        </div>

        <Composer value={input} onChange={setInput} onSend={send} onStop={stop} streaming={streaming} />
      </main>
    </div>
  );
}
