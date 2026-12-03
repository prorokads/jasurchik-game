const siteOrigin = "https://prorokads.github.io";
const botId = "9181038422";
const publicKeyHex = "e7bf03a2fa4602af4580703d88dda5bb59f32ed8b02a56c187fe7d34caed242d";
const maxAgeSeconds = 60 * 60;
const allowedActions = new Set(["open", "adopt", "feed", "play", "sleep", "trick", "link"]);
const gameErrors = new Set(["bad_name", "full", "tired", "asleep", "locked", "rested", "stale", "bad_species", "choose_first", "legacy_save_missing", "legacy_save_conflict"]);
const encoder = new TextEncoder();
const cors = {
  "Access-Control-Allow-Origin": siteOrigin,
  "Access-Control-Allow-Headers": "apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Cache-Control": "no-store",
  Vary: "Origin",
};

const telegramKey = crypto.subtle.importKey(
  "raw", Uint8Array.from(publicKeyHex.match(/../g)!, pair => parseInt(pair, 16)),
  { name: "Ed25519" }, false, ["verify"],
);

export async function verifyTelegramUser(
  initData: string,
  key?: CryptoKey,
  now = Math.floor(Date.now() / 1000),
): Promise<string> {
  const params = new URLSearchParams(initData);
  const fields = [...params.entries()];
  const signature = params.get("signature") ?? "";
  const authDate = params.get("auth_date") ?? "";

  if (!/^[\w-]{86}(?:==)?$/.test(signature) || !/^\d{10}$/.test(authDate) ||
      fields.length !== new Set(params.keys()).size ||
      fields.some(([name, value]) => !/^\w+$/.test(name) || /[\r\n]/.test(value))) {
    throw new Error("telegram_auth_invalid");
  }

  const checkFields = fields
    .filter(([name]) => name !== "hash" && name !== "signature")
    .sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0)
    .map(([name, value]) => `${name}=${value}`);
  const dataToCheck = encoder.encode(`${botId}:WebAppData\n${checkFields.join("\n")}`);
  const bytes = Uint8Array.from(
    atob(signature.replace(/-/g, "+").replace(/_/g, "/").padEnd(88, "=")),
    char => char.charCodeAt(0),
  );
  if (!await crypto.subtle.verify("Ed25519", key ?? await telegramKey, bytes, dataToCheck)) {
    throw new Error("telegram_auth_invalid");
  }

  const age = now - Number(authDate);
  if (age < -60 || age > maxAgeSeconds) throw new Error("telegram_auth_expired");
  const user = JSON.parse(params.get("user") ?? "null");
  if (!Number.isSafeInteger(user?.id) || user.id <= 0) throw new Error("telegram_auth_invalid");
  return String(user.id);
}

function json(body: unknown, status = 200) {
  return Response.json(body, { status, headers: cors });
}

export async function handleRequest(request: Request) {
  if (request.headers.get("origin") !== siteOrigin) return json({ error: "origin_denied" }, 403);
  if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: cors });
  if (request.method !== "POST") return json({ error: "method_not_allowed" }, 405);

  let payload;
  try {
    const body = await request.text();
    if (body.length > 16_384) return json({ error: "bad_request" }, 400);
    payload = JSON.parse(body);
    if (typeof payload?.initData !== "string" || !allowedActions.has(payload.action)) {
      return json({ error: "bad_request" }, 400);
    }
  } catch {
    return json({ error: "bad_request" }, 400);
  }

  let telegramId;
  try {
    telegramId = await verifyTelegramUser(payload.initData);
  } catch (error) {
    const reason = error instanceof Error && error.message === "telegram_auth_expired"
      ? error.message : "telegram_auth_invalid";
    return json({ error: reason }, 401);
  }

  const serviceKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  const url = Deno.env.get("SUPABASE_URL");
  if (!url || !serviceKey) return json({ error: "backend_unavailable" }, 503);

  try {
    let rpc = "telegram_pet_visit";
    let parameters: Record<string, unknown> = {
      p_telegram_id: telegramId,
      p_action: payload.action,
      p_name: typeof payload.name === "string" ? payload.name : null,
      p_rev: Number.isSafeInteger(payload.rev) ? payload.rev : null,
      p_request: typeof payload.requestId === "string" ? payload.requestId : null,
    };
    if (payload.action === "link") {
      const token = payload.legacyAccessToken;
      if (typeof token !== "string" || !/^[\w-]+\.[\w-]+\.[\w-]+$/.test(token)) {
        return json({ error: "legacy_session_required" }, 401);
      }
      const legacy = await fetch(`${url}/auth/v1/user`, {
        headers: { apikey: serviceKey, authorization: `Bearer ${token}` },
      });
      if (!legacy.ok) return json({ error: "legacy_session_required" }, 401);
      const { id } = await legacy.json();
      if (typeof id !== "string") return json({ error: "legacy_session_required" }, 401);
      rpc = "telegram_link_pet";
      parameters = { p_telegram_id: telegramId, p_owner: id };
    }
    const response = await fetch(`${url}/rest/v1/rpc/${rpc}`, {
      method: "POST",
      headers: { apikey: serviceKey, authorization: `Bearer ${serviceKey}`, "Content-Type": "application/json" },
      body: JSON.stringify(parameters),
    });
    const result = await response.json();
    if (response.ok) return json({ pet: result });
    if (gameErrors.has(result?.message)) return json({ error: result.message }, 409);
  } catch {
    return json({ error: "backend_unavailable" }, 503);
  }
  return json({ error: "backend_unavailable" }, 503);
}

if (typeof Deno !== "undefined") Deno.serve(handleRequest);
