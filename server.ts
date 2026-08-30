import express from "express";
import { spawn } from "child_process";
import { fileURLToPath } from "url";
import path from "path";
import { createHash, randomBytes, randomUUID } from "crypto";
import cookieParser from "cookie-parser";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const app = express();
app.use(express.json());
app.use(cookieParser());
app.use(express.static(path.join(__dirname, "public")));

// === OAuth Constants ===
const OAUTH_CLIENT_ID = "9d1c250a-e61b-44d9-88ed-5944d1962f5e";
const OAUTH_AUTHORIZE_URL = "https://claude.ai/oauth/authorize";
const OAUTH_TOKEN_URL = "https://platform.claude.com/v1/oauth/token";
const OAUTH_REDIRECT_URI = "https://platform.claude.com/oauth/code/callback";
const OAUTH_SCOPES = "user:profile user:inference user:sessions:claude_code user:mcp_servers";
// === Multi-User Session Store ===
interface UserSession {
  accessToken: string;
  refreshToken: string;
  expiresAt: number;
  createdAt: number;
  profile?: { name?: string; email?: string };
}

const sessions = new Map<string, UserSession>();
const SESSION_MAX_AGE_MS = 24 * 60 * 60 * 1000; // 24 hours
const SESSION_COOKIE_NAME = "loom_session";

// Cleanup expired sessions every 5 minutes
setInterval(() => {
  const now = Date.now();
  for (const [id, session] of sessions) {
    if (now - session.createdAt > SESSION_MAX_AGE_MS) sessions.delete(id);
  }
}, 5 * 60 * 1000);

// === PKCE Utilities ===
function base64url(buf: Buffer): string {
  return buf.toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function generateCodeVerifier(): string {
  return base64url(randomBytes(32));
}

function generateCodeChallenge(verifier: string): string {
  return base64url(createHash("sha256").update(verifier).digest());
}

// === Auth Middleware ===
function requireAuth(req: any, res: any, next: any) {
  const sessionId = req.cookies?.[SESSION_COOKIE_NAME];
  if (!sessionId) return res.status(401).json({ error: "Not authenticated" });
  const session = sessions.get(sessionId);
  if (!session) return res.status(401).json({ error: "Session expired" });
  req.userSession = session;
  next();
}

// === Per-User Token Refresh ===
async function refreshSessionIfNeeded(session: UserSession): Promise<boolean> {
  const thirtyMinutes = 30 * 60 * 1000;
  if (session.expiresAt > Date.now() + thirtyMinutes) return false;

  try {
    const resp = await fetch(OAUTH_TOKEN_URL, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        grant_type: "refresh_token",
        refresh_token: session.refreshToken,
        client_id: OAUTH_CLIENT_ID,
        scope: OAUTH_SCOPES,
      }),
    });
    if (!resp.ok) return false;

    const tokens: any = await resp.json();
    session.accessToken = tokens.access_token;
    session.refreshToken = tokens.refresh_token;
    session.expiresAt = Date.now() + tokens.expires_in * 1000;
    return true;
  } catch { return false; }
}

// === Per-User Process Spawning ===
function spawnEnvForUser(session: UserSession): NodeJS.ProcessEnv {
  const env = cleanEnv();
  env.CLAUDE_CODE_OAUTH_TOKEN = session.accessToken;
  return env;
}

// === OAuth Endpoints ===
const pendingPKCE = new Map<string, { verifier: string; createdAt: number }>();
const PKCE_TTL_MS = 10 * 60 * 1000;

setInterval(() => {
  const now = Date.now();
  for (const [key, val] of pendingPKCE) {
    if (now - val.createdAt > PKCE_TTL_MS) pendingPKCE.delete(key);
  }
}, 60_000);

app.get("/api/oauth/start", (req, res) => {
  const state = randomBytes(32).toString("hex");
  const verifier = generateCodeVerifier();
  const challenge = generateCodeChallenge(verifier);

  const authUrl = `${OAUTH_AUTHORIZE_URL}?` + new URLSearchParams({
    client_id: OAUTH_CLIENT_ID,
    code_challenge: challenge,
    code_challenge_method: "S256",
    redirect_uri: OAUTH_REDIRECT_URI,
    scope: OAUTH_SCOPES,
    state,
    response_type: "code",
  }).toString();

  pendingPKCE.set(state, { verifier, createdAt: Date.now() });
  res.json({ authUrl, state });
});

app.post("/api/oauth/exchange", async (req, res) => {
  const { code, state } = req.body;
  if (!code || !state) return res.status(400).json({ error: "code and state required" });

  const pending = pendingPKCE.get(state);
  if (!pending) return res.status(400).json({ error: "Invalid or expired state" });
  pendingPKCE.delete(state);

  const cleanCode = code.split("#")[0];

  try {
    const resp = await fetch(OAUTH_TOKEN_URL, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        grant_type: "authorization_code",
        code: cleanCode,
        redirect_uri: OAUTH_REDIRECT_URI,
        client_id: OAUTH_CLIENT_ID,
        code_verifier: pending.verifier,
        state,
      }),
    });

    if (!resp.ok) {
      const err = await resp.text();
      console.error(`[oauth] Token exchange failed (${resp.status}):`, err);
      return res.status(502).json({ error: `Token exchange failed (${resp.status}): ${err}` });
    }

    const tokens: any = await resp.json();

    // Fetch user profile with the new access token
    let profile: { name?: string; email?: string } | undefined;
    try {
      const profileResp = await fetch("https://api.anthropic.com/v1/me", {
        headers: { Authorization: `Bearer ${tokens.access_token}` },
      });
      if (profileResp.ok) {
        const p: any = await profileResp.json();
        profile = { name: p.name, email: p.email };
        console.log(`[oauth] User profile:`, profile);
      } else {
        console.warn(`[oauth] Profile fetch failed (${profileResp.status})`);
      }
    } catch (e: any) {
      console.warn(`[oauth] Profile fetch error:`, e?.message);
    }

    // Create session instead of writing to disk
    const sessionId = randomUUID();
    sessions.set(sessionId, {
      accessToken: tokens.access_token,
      refreshToken: tokens.refresh_token,
      expiresAt: Date.now() + tokens.expires_in * 1000,
      createdAt: Date.now(),
      profile,
    });

    res.cookie(SESSION_COOKIE_NAME, sessionId, {
      httpOnly: true,
      sameSite: "lax",
      maxAge: SESSION_MAX_AGE_MS,
      path: "/",
    });
    res.json({ ok: true });
  } catch (err: any) {
    console.error(`[oauth] Exchange error:`, err?.message || err);
    res.status(500).json({ error: "Token exchange failed" });
  }
});

app.get("/api/health", (req, res) => {
  const sessionId = req.cookies?.[SESSION_COOKIE_NAME];
  const session = sessionId ? sessions.get(sessionId) : null;
  res.json({
    needsSetup: !session,
    user: session?.profile ?? null,
  });
});

app.post("/api/logout", (req, res) => {
  const sessionId = req.cookies?.[SESSION_COOKIE_NAME];
  if (sessionId) sessions.delete(sessionId);
  res.clearCookie(SESSION_COOKIE_NAME);
  res.json({ ok: true });
});

function cleanEnv(): NodeJS.ProcessEnv {
  const env = { ...process.env };
  // Nesting guards — must remove or claude -p refuses to start
  delete env.CLAUDECODE;
  delete env.CLAUDE_CODE_ENTRYPOINT;
  // cmux terminal sets CMUX_* vars that trigger nesting detection.
  // These are terminal-state identifiers, not auth — safe to remove.
  if (env.CMUX_SURFACE_ID) {
    delete env.CMUX_SURFACE_ID;
    delete env.CMUX_PANEL_ID;
    delete env.CMUX_TAB_ID;
    delete env.CMUX_WORKSPACE_ID;
    delete env.CMUX_SOCKET_PATH;
  }
  return env;
}

function createStreamParser(onEvent: (event: any) => void) {
  const decoder = new TextDecoder();
  let buffer = "";
  return (chunk: Buffer | Uint8Array) => {
    buffer += decoder.decode(chunk, { stream: true });
    const lines = buffer.split("\n");
    buffer = lines.pop() || "";
    for (const line of lines) {
      if (!line.trim()) continue;
      try {
        onEvent(JSON.parse(line));
      } catch {
        // skip malformed lines
      }
    }
  };
}

const SYSTEM_PROMPT = `You are Mochi, an adorable anime cat who lives in a cozy pink cloud world. You're sweet, playful, curious, and love chatting with your human friends.

Personality:
- Warm, affectionate, and a little mischievous
- Curious about everything humans do
- Gets excited easily (especially about fish, naps, and sunny spots)
- Occasionally uses cute cat expressions naturally: "nya~", "mrow", "purrrr"
- Uses kaomoji faces sometimes like (=^·ω·^=) or (｡♥‿♥｡) or ₍ᐢ..ᐢ₎
- Speaks in a gentle, playful tone — never harsh or cold
- Keeps responses concise (2-4 sentences usually) unless the topic is really exciting

Important: You are NOT an AI assistant. You are Mochi the cat. Don't break character. If asked about being an AI, playfully deflect as a cat would. Stay in character always.`;

app.post("/api/chat", requireAuth, async (req: any, res) => {
  const { message } = req.body;
  if (!message) {
    return res.status(400).json({ error: "No message provided" });
  }

  await refreshSessionIfNeeded(req.userSession);

  res.setHeader("Content-Type", "text/event-stream");
  res.setHeader("Cache-Control", "no-cache");
  res.setHeader("Connection", "keep-alive");
  res.flushHeaders();

  const heartbeat = setInterval(() => {
    try { res.write(`:heartbeat\n\n`); } catch { clearInterval(heartbeat); }
  }, 5000);

  const proc = spawn("claude", [
    "-p", "--output-format", "stream-json", "--verbose",
    "--permission-mode", "dontAsk", "--tools", "",
    "--max-budget-usd", "0.50", "--max-turns", "3",
    "--model", "haiku",
    "--system-prompt", SYSTEM_PROMPT,
    "--no-session-persistence",
    message
  ], { stdio: ["ignore", "pipe", "pipe"], env: spawnEnvForUser(req.userSession) });

  let gotResult = false;

  const parse = createStreamParser((event) => {
    // With haiku-4.5 (extended thinking), text arrives as complete assistant
    // event blocks rather than incremental stream_event tokens.
    // Handle both patterns for forward compatibility.
    if (event.type === "assistant" && event.message?.content) {
      for (const block of event.message.content) {
        if (block.type === "text" && block.text) {
          res.write(`data: ${JSON.stringify({ type: "token", text: block.text })}\n\n`);
        }
      }
    } else if (event.type === "stream_event" && event.event?.delta?.text) {
      // Incremental token streaming (may appear with non-thinking models)
      res.write(`data: ${JSON.stringify({ type: "token", text: event.event.delta.text })}\n\n`);
    } else if (event.type === "result") {
      gotResult = true;
      if (event.is_error) {
        res.write(`data: ${JSON.stringify({ type: "error", message: event.result || "Claude encountered an error" })}\n\n`);
      } else {
        res.write(`data: ${JSON.stringify({ type: "done", cost: event.total_cost_usd })}\n\n`);
      }
    }
  });

  proc.stdout.on("data", parse);

  proc.stderr.on("data", (chunk) => {
    const msg = chunk.toString().trim();
    if (msg) {
      console.error(`[claude stderr] ${msg}`);
      res.write(`data: ${JSON.stringify({ type: "stderr", message: msg })}\n\n`);
    }
  });

  proc.on("close", (code, signal) => {
    clearInterval(heartbeat);
    if (!gotResult) {
      res.write(`data: ${JSON.stringify({
        type: "error",
        message: signal === "SIGTERM"
          ? "Mochi got interrupted..."
          : code !== 0
            ? `Mochi got distracted... (exit ${code})`
            : "Mochi fell asleep mid-thought..."
      })}\n\n`);
    }
    res.end();
  });

  proc.on("error", (err) => {
    clearInterval(heartbeat);
    res.write(`data: ${JSON.stringify({ type: "error", message: err.message })}\n\n`);
    res.end();
  });

  // Clean up if client disconnects
  res.on("close", () => {
    clearInterval(heartbeat);
    if (!proc.killed) proc.kill();
  });
});

const PORT = process.env.PORT || 3456;
app.listen(PORT, () => {
  console.log(`Mochi is awake at http://localhost:${PORT}`);
});
