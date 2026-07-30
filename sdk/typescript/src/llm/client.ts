// LLM client: minimal OpenAI-compatible chat completions client. Uses native
// fetch (no SDK dependency). The API key is held in-memory only and sent via
// the Authorization header — never on argv, never persisted to disk.
//
// Endpoint is OpenAI-compatible: OPENAI_API_BASE (default https://api.openai.com/v1)
// + /chat/completions. Works with any compatible local server (Ollama/LM Studio).

import { LlmUnavailableError } from "../errors.js";

export interface ChatMessage {
  readonly role: "system" | "user" | "assistant" | "tool";
  readonly content: string;
  /** For role:"tool" or assistant tool_call responses, the tool call id. */
  readonly toolCallId?: string;
  /** Assistant messages may carry tool_calls instead of content. */
  readonly toolCalls?: readonly ToolCall[];
}

export interface ToolCall {
  readonly id: string;
  readonly type: "function";
  readonly function: { readonly name: string; readonly arguments: string };
}

export interface ToolDefinition {
  readonly type: "function";
  readonly function: {
    readonly name: string;
    readonly description: string;
    readonly parameters: object; // JSON Schema
  };
}

/** Request a structured JSON response. OpenAI-compatible: response_format with
 *  json_schema. Falls back gracefully on endpoints that don't support it. */
export interface ResponseFormat {
  readonly type: "json_schema" | "json_object";
  readonly jsonSchema?: { readonly name: string; readonly schema: object; readonly strict?: boolean };
}

export interface ChatRequest {
  readonly model: string;
  readonly messages: readonly ChatMessage[];
  readonly temperature?: number;
  readonly maxTokens?: number;
  /** Optional reasoning effort hint (OpenAI o-series / compatible). */
  readonly reasoningEffort?: "low" | "medium" | "high";
  /** Optional tools the model may call (scoped read-only fetches, etc.). */
  readonly tools?: readonly ToolDefinition[];
  /** Force the model to call a specific tool, or "none"/"auto". */
  readonly toolChoice?: "none" | "auto" | "required" | { readonly type: "function"; readonly function: { readonly name: string } };
  /** Request a structured JSON response. */
  readonly responseFormat?: ResponseFormat;
  readonly signal?: AbortSignal;
}

export interface ChatResponse {
  readonly content: string;
  readonly model: string;
  readonly usage?: { readonly prompt_tokens?: number; readonly completion_tokens?: number };
  readonly finishReason?: string;
  /** Tool calls the model issued, if any. */
  readonly toolCalls?: readonly ToolCall[];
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
        messages: req.messages.map((m) => {
          const out: Record<string, unknown> = { role: m.role, content: m.content };
          if (m.toolCallId) out["tool_call_id"] = m.toolCallId;
          if (m.toolCalls) out["tool_calls"] = m.toolCalls;
          return out;
        }),
        temperature: req.temperature ?? 0,
      };
      if (req.maxTokens) body["max_tokens"] = req.maxTokens;
      if (req.reasoningEffort) body["reasoning_effort"] = req.reasoningEffort;
      if (req.tools && req.tools.length > 0) body["tools"] = req.tools;
      if (req.toolChoice) body["tool_choice"] = req.toolChoice;
      if (req.responseFormat) {
        if (req.responseFormat.type === "json_schema" && req.responseFormat.jsonSchema) {
          body["response_format"] = {
            type: "json_schema",
            json_schema: {
              name: req.responseFormat.jsonSchema.name,
              schema: req.responseFormat.jsonSchema.schema,
              ...(req.responseFormat.jsonSchema.strict !== undefined
                ? { strict: req.responseFormat.jsonSchema.strict }
                : {}),
            },
          };
        } else {
          body["response_format"] = { type: "json_object" };
        }
      }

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
        choices?: {
          message?: { content?: string | null; tool_calls?: ToolCall[] };
          finish_reason?: string;
        }[];
        model?: string;
        usage?: { prompt_tokens?: number; completion_tokens?: number };
      };
      const choice = data.choices?.[0];
      const content = choice?.message?.content ?? "";
      const toolCalls = choice?.message?.tool_calls;
      // Empty is only an error when there are no tool calls either.
      if (!content && (!toolCalls || toolCalls.length === 0)) {
        throw new LlmUnavailableError("LLM returned empty content and no tool calls");
      }
      return {
        content: content ?? "",
        model: data.model ?? req.model,
        usage: data.usage,
        finishReason: choice?.finish_reason,
        toolCalls,
      };
    },
  };
}

/** Parse a compact JSON value out of an LLM response (tolerant: strips code
 *  fences and surrounding prose). Supports both objects {...} and arrays [...]. */
export function parseJsonResponse<T>(content: string): T {
  let text = content.trim();
  // Strip ```json ... ``` fences.
  const fence = text.match(/```(?:json)?\s*([\s\S]*?)```/i);
  if (fence) text = fence[1].trim();
  // Find the outermost JSON value: prefer an array [ ... ] if present, else { ... }.
  const arrStart = text.indexOf("[");
  const objStart = text.indexOf("{");
  let start = -1;
  let close = "]";
  let end = -1;
  if (arrStart >= 0 && (objStart < 0 || arrStart < objStart)) {
    start = arrStart;
    close = "]";
    end = text.lastIndexOf("]");
  } else if (objStart >= 0) {
    start = objStart;
    close = "}";
    end = text.lastIndexOf("}");
  }
  if (start >= 0 && end > start) text = text.slice(start, end + 1);
  try {
    return JSON.parse(text) as T;
  } catch (err) {
    throw new LlmUnavailableError(`LLM JSON parse failed: ${(err as Error).message}\n--- raw ---\n${content.slice(0, 1000)}`);
  }
}
