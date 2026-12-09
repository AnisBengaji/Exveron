import { BookOpen, Radar, ArrowUpRight } from "lucide-react";
import Logo from "./Logo";

const CARDS = [
  { kind: "Learn", icon: <BookOpen size={15} />, q: "How do I test an API endpoint for BOLA?", t: "How do I test an API endpoint for BOLA?" },
  { kind: "Learn", icon: <BookOpen size={15} />, q: "Explain a JWT 'alg:none' authentication bypass.", t: "Explain a JWT “alg:none” authentication bypass" },
  { kind: "Assess", icon: <Radar size={15} />, q: "Pentest http://juice.acme.lab:3000", t: "Pentest http://juice.acme.lab:3000" },
  { kind: "Assess", icon: <Radar size={15} />, q: "Scan localhost:5000 for sqli and idor", t: "Scan localhost:5000 for sqli and idor" },
];

export default function Welcome({ onPick }: { onPick: (q: string) => void }) {
  return (
    <div className="mx-auto flex max-w-2xl flex-col items-center px-5 pt-[12vh] text-center animate-fade-up">
      <Logo size={58} className="mb-5 rounded-2xl shadow-glow" />
      <h1 className="text-[26px] font-semibold tracking-tight">What can I help you test?</h1>
      <p className="mt-2 text-[15px] text-muted">
        Ask about web &amp; API attack techniques, or launch a scope-locked assessment in plain language.
      </p>

      <div className="mt-8 grid w-full grid-cols-1 gap-3 sm:grid-cols-2">
        {CARDS.map((c) => (
          <button
            key={c.t}
            onClick={() => onPick(c.q)}
            className="group relative overflow-hidden rounded-2xl border border-line bg-surface2/70 p-4 text-left transition hover:border-brand/50 hover:bg-elevated"
          >
            <div className="flex items-center gap-2 text-2xs font-semibold uppercase tracking-wider text-brand">
              {c.icon}
              {c.kind}
            </div>
            <div className="mt-2 pr-5 text-[14px] leading-snug text-ink">{c.t}</div>
            <ArrowUpRight
              size={16}
              className="absolute right-3 top-3 text-faint opacity-0 transition group-hover:opacity-100"
            />
          </button>
        ))}
      </div>
    </div>
  );
}
