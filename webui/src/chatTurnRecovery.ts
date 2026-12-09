/** Logical turn completion is separate from recoverable transport state. */
export type ChatTurnMode = "local" | "remote";
export type ChatTurnTerminal = "done" | "aborted" | "error";
type TerminalData = Record<string, unknown>;

export interface ChatTurnCompletion {
  conversationId: string | null;
  alignHistory: boolean;
  drainQueue: boolean;
}

export function createChatTurnRecovery(options: {
  mode: ChatTurnMode;
  isStale(): boolean;
  finish(completion: ChatTurnCompletion): void;
  reconnecting(): void;
}) {
  let finished = false;
  const complete = (status: string, conversationId: unknown) => {
    if (finished || options.isStale()) return;
    finished = true;
    options.finish({
      conversationId: typeof conversationId === "string" && conversationId ? conversationId : null,
      alignHistory: options.mode === "remote",
      drainQueue: status === "done",
    });
  };
  return {
    status(status: string) {
      if (!finished && !options.isStale() && status === "reconnecting") options.reconnecting();
      // Disconnect/hidden/offline are transport states, never logical completion.
    },
    snapshot(snapshot: { finished?: boolean; status?: string; conversation_id?: string | null }) {
      if (snapshot.finished) complete(snapshot.status || "", snapshot.conversation_id);
    },
    bind(
      stream: { addEventListener(type: string, listener: (event: MessageEvent) => void): void },
      render: Record<ChatTurnTerminal, (data: TerminalData) => void>,
    ) {
      for (const status of ["done", "aborted", "error"] as const) {
        stream.addEventListener(status, (event) => {
          if (finished || options.isStale() || typeof event.data !== "string" || !event.data) return;
          let data: TerminalData;
          try {
            const parsed: unknown = JSON.parse(event.data);
            if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return;
            data = parsed as TerminalData;
          } catch { return; }
          render[status](data);
          complete(status, data.conversation_id);
        });
      }
    },
  };
}

/** Shared by ChatPane's real drain callback, including its send eligibility guards. */
export function takeQueuedChatTurn<T>(queue: readonly T[], state: {
  mounted: boolean;
  readonly: boolean;
  team: boolean;
  federation: boolean;
  streaming: boolean;
  interrupting: boolean;
}): { next: T; rest: T[] } | null {
  if (!state.mounted || state.readonly || state.team || state.federation ||
      state.streaming || state.interrupting || queue.length === 0) return null;
  return { next: queue[0], rest: queue.slice(1) };
}
