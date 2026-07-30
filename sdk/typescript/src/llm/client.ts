// LLM client: minimal OpenAI-compatible chat completions client. Uses native
// fetch (no SDK dependency). The API key is held in-memory only and sent via
// the Authorization header — never on argv, never persisted to disk.
//
// Endpoint is OpenAI-compatible: OPENAI_API_BASE (default https://api.openai.com/v1)
// + /chat/completions. Works with any compatible local server (Ollama/LM Studio).

import { LlmUnavailableError } from "../errors.js";

export interface ChatMessage {
  readonly role: "system" | "user" | "assistant";
  readonly content: string;
}

export interface ChatRequest {
  readonly model: string;
  readonly messages: readonly ChatMessage[];
  readonly temperature?: number;
  readonly maxTokens?: number;
  /** Optional reasoning effort hint (OpenAI o-series / compatible). */
  readonly reasoningEffort?: "low" | "medium" | "high";
  readonly signal?: AbortSignal;
}

export interface ChatResponse {
  readonly content: string;
  readonly model: string;
  readonly usage?: { readonly prompt_tokens?: number; readonly completion_tokens?: number };
  readonly finishReason?: string;
}

export interface LlmClient {
  chat(req: ChatRequest): Promise<ChatResponse>;
}

export interface HttpClientOptions {
  readonly apiKey: string | null;
  readonly baseUrl?: string;
  /** Override fetch (for tests). */
  readonly fetchImpl?: typeof fetch;
}

const DEFAULT_BASE = "https://api.openai.com/v1";

/** Create an OpenAI-compatible chat client. Key is kept in-memory only. */
export function createLlmClient(options: HttpClientOptions): LlmClient {
  const baseUrl = (options.baseUrl ?? process.env["OPENAI_API_BASE"] ?? DEFAULT_BASE).replace(/\/$/, "");
  const fetchImpl = options.fetchImpl ?? fetch;

  return {
    async chat(req: ChatRequest): Promise<ChatResponse> {
      if (!options.apiKey) {
        throw new LlmUnavailableError("no API key configured for LLM client");
      }
      const body: Record<string, unknown> = {
        model: req.model,
        messages: req.messages.map((m) => ({ role: m.role, content: m.content })),
        temperature: req.temperature ?? 0,
      };
      if (req.maxTokens) body["max_tokens"] = req.maxTokens;
      if (req.reasoningEffort) body["reasoning_effort"] = req.reasoningEffort;

      let resp: Response;
      try {
        resp = await fetchImpl(`${baseUrl}/chat/completions`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${options.apiKey}`,
          },
          body: JSON.stringify(body),
          signal: req.signal,
        });
      } catch (err) {
        throw new LlmUnavailableError(`LLM request failed: ${(err as Error).message}`, { cause: err });
      }

      if (!resp.ok) {
        const text = await resp.text().catch(() => "");
        throw new LlmUnavailableError(
          `LLM returned ${resp.status} ${resp.statusText}: ${text.slice(0, 500)}`,
        );
      }

      let json: unknown;
      try {
        json = await resp.json();
      } catch (err) {
        throw new LlmUnavailableError(`LLM response not JSON: ${(err as Error).message}`, { cause: err });
      }

      const data = json as {
        choices?: { message?: { content?: string }; finish_reason?: string }[];
        model?: string;
        usage?: { prompt_tokens?: number; completion_tokens?: number };
      };
      const content = data.choices?.[0]?.message?.content ?? "";
      if (!content) {
        throw new LlmUnavailableError("LLM returned empty content");
      }
      return {
        content,
        model: data.model ?? req.model,
        usage: data.usage,
        finishReason: data.choices?.[0]?.finish_reason,
      };
    },
  };
}

/** Parse a compact JSON object out of an LLM response (tolerant: strips code fences). */
export function parseJsonResponse<T>(content: string): T {
  let text = content.trim();
  // Strip ```json ... ``` fences.
  const fence = text.match(/```(?:json)?\s*([\s\S]*?)```/i);
  if (fence) text = fence[1].trim();
  // Find the outermost { ... } if there's prose around it.
  const start = text.indexOf("{");
  const end = text.lastIndexOf("}");
  if (start >= 0 && end > start) text = text.slice(start, end + 1);
  try {
    return JSON.parse(text) as T;
  } catch (err) {
    throw new LlmUnavailableError(`LLM JSON parse failed: ${(err as Error).message}\n--- raw ---\n${content.slice(0, 1000)}`);
  }
}
