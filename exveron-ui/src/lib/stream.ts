import type { SSEvent } from "./types";

export type Turn = { role: "user" | "assistant"; content: string };

/** POST the conversation to /api/message and invoke onEvent for each SSE event. */
export async function streamMessage(
  history: Turn[],
  onEvent: (ev: SSEvent) => void,
  signal: AbortSignal
): Promise<void> {
  const res = await fetch("/api/message", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ messages: history }),
    signal,
  });
  if (!res.body) throw new Error("no response body");

  const reader = res.body.getReader();
  const dec = new TextDecoder();
  let buf = "";

  for (;;) {
    const { value, done } = await reader.read();
    if (done) break;
    buf += dec.decode(value, { stream: true });
    const parts = buf.split("\n\n");
    buf = parts.pop() ?? "";
    for (const part of parts) {
      const line = part.split("\n").find((l) => l.startsWith("data:"));
      if (!line) continue;
      try {
        onEvent(JSON.parse(line.slice(5).trim()) as SSEvent);
      } catch {
        /* ignore malformed frames */
      }
    }
  }
}

export type AppConfig = { scope: { cidrs: string[]; hosts: string[] }; model: string; reason_model: string | null; store: string };

export async function fetchConfig(): Promise<AppConfig | null> {
  try {
    const r = await fetch("/api/config");
    return (await r.json()) as AppConfig;
  } catch {
    return null;
  }
}
