import type { Config } from "@netlify/functions";
import { requireUser } from "../lib/auth.mts";

// Session-gated streaming proxy to the Anthropic Messages API.
// Only signed-in, approved accounts may call it. The API key lives only in ANTHROPIC_API_KEY.
const MAX_BODY = 5_500_000;
const MAX_TOKENS = 8000;

const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });

export default async (req: Request) => {
  if (req.method !== "POST") return json(405, { error: "POST only" });
  const user = await requireUser(req);
  if (!user) return json(401, { error: "Please sign in.", login: "/login" });
  const apiKey = Netlify.env.get("ANTHROPIC_API_KEY");
  if (!apiKey) return json(500, { error: "Server is missing ANTHROPIC_API_KEY." });

  const raw = await req.text();
  if (raw.length > MAX_BODY) return json(413, { error: "Request too large; send fewer or smaller pages." });
  let body: any;
  try { body = JSON.parse(raw); } catch { return json(400, { error: "Bad JSON." }); }

  const model = Netlify.env.get("CLAUDE_MODEL") || "claude-sonnet-5-5";
  const payload = {
    model,
    max_tokens: Math.min(Number(body.max_tokens) || 4000, MAX_TOKENS),
    system: typeof body.system === "string" ? body.system : undefined,
    messages: body.messages,
    stream: true,
  };
  if (!Array.isArray(payload.messages)) return json(400, { error: "messages required" });

  const upstream = await fetch("https://api.anthropic.com/v1/messages", {
    method: "POST",
    headers: { "content-type": "application/json", "x-api-key": apiKey, "anthropic-version": "2023-06-01" },
    body: JSON.stringify(payload),
  });
  if (!upstream.ok || !upstream.body) {
    const t = await upstream.text();
    // Never pass Anthropic's 401/403 through: the app would read it as "your sign-in ended".
    const keyProblem = upstream.status === 401 || upstream.status === 403;
    return json(keyProblem ? 502 : upstream.status || 502, {
      error: keyProblem ? "The server's Anthropic API key was rejected — update ANTHROPIC_API_KEY in Netlify." : "Anthropic API error",
      detail: t.slice(0, 600),
    });
  }
  return new Response(upstream.body, { headers: { "content-type": "text/event-stream", "cache-control": "no-store" } });
};

export const config: Config = { path: "/api/claude", method: "POST" };
