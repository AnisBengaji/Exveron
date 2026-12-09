import { useEffect, useRef } from "react";
import { ArrowUp, Square } from "lucide-react";

export default function Composer({
  value,
  onChange,
  onSend,
  onStop,
  streaming,
}: {
  value: string;
  onChange: (v: string) => void;
  onSend: () => void;
  onStop: () => void;
  streaming: boolean;
}) {
  const ref = useRef<HTMLTextAreaElement>(null);

  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    el.style.height = "auto";
    el.style.height = Math.min(el.scrollHeight, 200) + "px";
  }, [value]);

  return (
    <div className="px-4 pb-5 pt-2">
      <div className="mx-auto max-w-3xl">
        <div className="flex items-end gap-2 rounded-2xl border border-line2 bg-surface2/80 p-2 pl-4 shadow-card backdrop-blur transition focus-within:border-brand/60 focus-within:shadow-glow">
          <textarea
            ref={ref}
            rows={1}
            value={value}
            onChange={(e) => onChange(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter" && !e.shiftKey) {
                e.preventDefault();
                if (!streaming) onSend();
              }
            }}
            placeholder="Ask a security question, or: pentest http://juice.acme.lab:3000"
            className="max-h-[200px] flex-1 resize-none bg-transparent py-2 text-[15px] leading-relaxed text-ink outline-none placeholder:text-faint"
          />
          {streaming ? (
            <button
              onClick={onStop}
              className="grid h-9 w-9 shrink-0 place-items-center rounded-xl bg-crit/90 text-white transition hover:bg-crit"
              title="Stop"
            >
              <Square size={15} fill="currentColor" />
            </button>
          ) : (
            <button
              onClick={onSend}
              disabled={!value.trim()}
              className="grid h-9 w-9 shrink-0 place-items-center rounded-xl bg-brand text-brand-ink transition enabled:hover:brightness-110 disabled:cursor-not-allowed disabled:bg-line2 disabled:text-faint"
              title="Send"
            >
              <ArrowUp size={17} strokeWidth={2.5} />
            </button>
          )}
        </div>
        <div className="mt-2 text-center text-2xs text-faint">
          Exveron tests only in-scope targets · Enter to send · Shift+Enter for a new line
        </div>
      </div>
    </div>
  );
}
