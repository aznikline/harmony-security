// Tests for the structured-output / tool-calling LLM client. Uses a mock
// fetch to avoid network. Verifies: response_format json_schema is sent,
// tool_calls are parsed, empty-with-no-toolcalls raises.

import { test, expect, mock } from "bun:test";
import { createLlmClient, parseJsonResponse } from "../src/llm/client.js";
import type { ChatRequest } from "../src/llm/client.js";

function mockFetch(response: object) {
  const m = mock(async () =>
    new Response(JSON.stringify(response), {
      status: 200,
      headers: { "content-type": "application/json" },
    }),
  );
  return m as unknown as typeof fetch;
}

test("chat sends response_format json_schema when requested", async () => {
  const captured: { url: string; init: RequestInit } = { url: "", init: {} };
  const f = mock(async (url: string, init: RequestInit) => {
    captured.url = url as string;
    captured.init = init;
    return new Response(
      JSON.stringify({
        choices: [{ message: { content: '{"verdict":"confirmed"}' }, finish_reason: "stop" }],
        model: "gpt-5",
        usage: { prompt_tokens: 10, completion_tokens: 5 },
      }),
      { status: 200, headers: { "content-type": "application/json" } },
    );
  }) as unknown as typeof fetch;

  const client = createLlmClient({ apiKey: "k", fetchImpl: f });
  const resp = await client.chat({
    model: "gpt-5",
    messages: [{ role: "user", content: "judge this" }],
    responseFormat: {
      type: "json_schema",
      jsonSchema: { name: "verdict", schema: { type: "object", properties: { verdict: { type: "string" } } } },
    },
  });

  expect(resp.content).toContain("confirmed");
  const body = JSON.parse((captured.init.body as string) ?? "{}");
  expect(body.response_format.type).toBe("json_schema");
  expect(body.response_format.json_schema.name).toBe("verdict");
  expect(body.response_format.json_schema.schema.type).toBe("object");
});

test("chat parses tool_calls from the response", async () => {
  const f = mockFetch({
    choices: [
      {
        message: {
          content: null,
          tool_calls: [
            { id: "call_1", type: "function", function: { name: "fetch_method", arguments: '{"m":"foo"}' } },
          ],
        },
        finish_reason: "tool_calls",
      },
    ],
    model: "gpt-5",
  });
  const client = createLlmClient({ apiKey: "k", fetchImpl: f });
  const resp = await client.chat({
    model: "gpt-5",
    messages: [{ role: "user", content: "fetch foo" }],
    tools: [
      { type: "function", function: { name: "fetch_method", description: "get a method", parameters: { type: "object" } } },
    ],
    toolChoice: "auto",
  });
  expect(resp.toolCalls).toBeDefined();
  expect(resp.toolCalls!.length).toBe(1);
  expect(resp.toolCalls![0].function.name).toBe("fetch_method");
  expect(resp.content).toBe(""); // null content → empty string, not an error
});

test("empty content with no tool_calls raises LlmUnavailableError", async () => {
  const f = mockFetch({
    choices: [{ message: { content: null }, finish_reason: "stop" }],
    model: "gpt-5",
  });
  const client = createLlmClient({ apiKey: "k", fetchImpl: f });
  await expect(
    client.chat({ model: "gpt-5", messages: [{ role: "user", content: "x" }] }),
  ).rejects.toThrow(/empty content and no tool calls/);
});

test("non-ok response raises with status", async () => {
  const f = mock(async () =>
    new Response("rate limited", { status: 429 }),
  ) as unknown as typeof fetch;
  const client = createLlmClient({ apiKey: "k", fetchImpl: f });
  await expect(
    client.chat({ model: "gpt-5", messages: [{ role: "user", content: "x" }] }),
  ).rejects.toThrow(/429/);
});

test("parseJsonResponse strips code fences and prose", () => {
  const out = parseJsonResponse<{ a: number }>("Here you go:\n```json\n{\"a\":1}\n```\n");
  expect(out.a).toBe(1);
  const out2 = parseJsonResponse<{ b: number }>("blah {\"b\":2} blah");
  expect(out2.b).toBe(2);
});

test("no apiKey raises", async () => {
  const client = createLlmClient({ apiKey: null, fetchImpl: fetch });
  await expect(
    client.chat({ model: "gpt-5", messages: [{ role: "user", content: "x" }] }),
  ).rejects.toThrow(/no API key/);
});
