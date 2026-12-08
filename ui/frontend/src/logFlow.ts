import type { AppState, LogLine } from "./api";

export function connectionLogs(state: AppState | null): LogLine[] {
  const entries = [...(state?.engine.logs ?? []), ...(state?.telegram?.logs ?? [])];
  return entries.sort((a, b) => (Date.parse(a.at) || 0) - (Date.parse(b.at) || 0)).slice(-400);
}

// The journal behind the session window keeps its place while the Home screen is away: switching tabs must not start it over.
export type FlowEvent = { key: string; text: string; keep?: boolean };
export type FlowRow = { id: number; text: string };
export type Flow = { session: string; rows: FlowRow[]; cursor: number; at: number; seen: string[]; state?: string };

export const STEP = 1500;
// Enough rows to reach past the top of the window, so the oldest line is dropped out of sight.
export const ROWS = 24;
const OPENING = 6;
// A phrase that is still among the latest rows is not said again, whatever event repeats it.
const RECENT = 8;
const SEEN = 1200;

export const emptyFlow = (session = ""): Flow => ({ session, rows: [], cursor: 0, at: 0, seen: [] });

// Only events that were not shown yet enter at the bottom; with nothing new the feed stands still.
export function advance(flow: Flow, events: FlowEvent[], now: number, count = 1): Flow {
  let { rows, cursor, state } = flow;
  const seen = new Set(flow.seen);
  const fresh: string[] = [];
  let added = 0;
  for (const event of events) {
    if (added >= count) break;
    if (seen.has(event.key)) continue;
    seen.add(event.key);
    fresh.push(event.key);
    // A state (VPN on/off) repeats only when it changed; any other phrase, when it is no longer in sight.
    if (event.keep ? event.text === state : rows.slice(-RECENT).some((row) => row.text === event.text)) continue;
    if (event.keep) state = event.text;
    rows = [...rows.slice(-ROWS), { id: cursor++, text: event.text }];
    added++;
  }
  if (!fresh.length) return flow;
  return { ...flow, rows, cursor, state, at: added ? now : flow.at, seen: [...flow.seen, ...fresh].slice(-SEEN) };
}

// A new session opens with its latest events; a returning screen gets the ones that arrived while it was away.
export function resume(flow: Flow, session: string, events: FlowEvent[], now: number): Flow {
  if (flow.session !== session) {
    const start = emptyFlow(session);
    return advance({ ...start, seen: events.slice(0, -OPENING).filter((event) => !event.keep).map((event) => event.key).slice(-SEEN) }, events, now, OPENING);
  }
  return advance(flow, events, now, Math.max(1, Math.min(ROWS + 1, Math.floor((now - flow.at) / STEP))));
}
