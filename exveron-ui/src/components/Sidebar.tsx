import { Plus, ShieldCheck, Radar, BookOpen, Github } from "lucide-react";
import type { AppConfig } from "../lib/stream";
import Logo from "./Logo";

export default function Sidebar({
  config,
  onNew,
  onExample,
}: {
  config: AppConfig | null;
  onNew: () => void;
  onExample: (q: string) => void;
}) {
  const hosts = config?.scope.hosts ?? [];
  return (
    <aside className="hidden md:flex w-[264px] shrink-0 flex-col border-r border-line bg-surface/60 backdrop-blur">
      <div className="flex items-center gap-2.5 px-4 h-14 border-b border-line">
        <Logo size={32} className="rounded-[9px]" />
        <div className="leading-tight">
          <div className="font-semibold tracking-tight">Exveron</div>
          <div className="text-2xs text-faint">red-team assistant</div>
        </div>
      </div>

      <div className="p-3">
        <button
          onClick={onNew}
          className="group flex w-full items-center gap-2 rounded-xl border border-line2 bg-surface2 px-3 py-2.5 text-sm font-medium text-ink transition hover:border-brand/60 hover:shadow-glow"
        >
          <Plus size={16} className="text-brand" />
          New session
        </button>
      </div>

      <div className="px-3 pb-2 text-2xs font-medium uppercase tracking-wider text-faint">Quick start</div>
      <nav className="flex flex-col gap-1 px-2">
        <SideItem icon={<BookOpen size={15} />} label="What is BOLA?" onClick={() => onExample("How do I test an API endpoint for BOLA?")} />
        <SideItem icon={<BookOpen size={15} />} label="JWT alg:none bypass" onClick={() => onExample("Explain a JWT 'alg:none' authentication bypass.")} />
        <SideItem icon={<Radar size={15} />} label="Pentest Juice Shop" onClick={() => onExample("Pentest http://juice.acme.lab:3000")} />
        <SideItem icon={<Radar size={15} />} label="Scan localhost:5000" onClick={() => onExample("Scan localhost:5000 for sqli and idor")} />
      </nav>

      <div className="mt-auto p-3">
        <div className="rounded-xl border border-line bg-surface2 p-3">
          <div className="flex items-center gap-2 text-xs font-medium text-ok">
            <ShieldCheck size={14} />
            Scope-locked
          </div>
          <div className="mt-1.5 text-2xs leading-relaxed text-faint">
            Tests run only against authorized hosts:
          </div>
          <div className="mt-1.5 flex flex-wrap gap-1">
            {hosts.length ? (
              hosts.slice(0, 4).map((h) => (
                <span key={h} className="rounded-md bg-elevated px-1.5 py-0.5 font-mono text-2xs text-muted">
                  {h}
                </span>
              ))
            ) : (
              <span className="font-mono text-2xs text-faint">loading…</span>
            )}
          </div>
        </div>
        <a
          href="https://github.com/AnisBengaji/Exveron"
          target="_blank"
          rel="noreferrer"
          className="mt-2 flex items-center gap-2 px-1 text-2xs text-faint transition hover:text-muted"
        >
          <Github size={13} /> AnisBengaji/Exveron
        </a>
      </div>
    </aside>
  );
}

function SideItem({ icon, label, onClick }: { icon: React.ReactNode; label: string; onClick: () => void }) {
  return (
    <button
      onClick={onClick}
      className="flex items-center gap-2.5 rounded-lg px-2.5 py-2 text-left text-sm text-muted transition hover:bg-surface2 hover:text-ink"
    >
      <span className="text-faint">{icon}</span>
      <span className="truncate">{label}</span>
    </button>
  );
}
