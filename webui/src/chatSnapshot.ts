import type { ChatMessageItem, ChatToolCall } from "./types";

/** All stream-rendered fields are replaced together, retaining only UI identity. */
export function replaceAssistantSnapshot(message: ChatMessageItem, snapshot: {
  content: string;
  thinking: string;
  tool_calls: ChatToolCall[];
  status: string;
  finished: boolean;
  terminal?: Record<string, unknown>;
}): ChatMessageItem {
  const terminal = snapshot.terminal || {};
  let content = snapshot.content;
  if (snapshot.finished) {
    if (snapshot.status === "done" && !content.trim()) {
      content = typeof terminal.response === "string" ? terminal.response : "(无文本输出)";
    } else if (snapshot.status === "aborted") {
      content = (content || (typeof terminal.partial_text === "string" ? terminal.partial_text : "")) + "\n\n*[已停止生成]*";
    } else if (snapshot.status === "error" && !content) {
      content = `⚠️ ${typeof terminal.error === "string" ? terminal.error : "对话执行出错"}`;
    }
  }
  return { ...message, content, thinking: snapshot.thinking, tool_calls: snapshot.tool_calls,
    status: snapshot.status.toUpperCase() };
}
