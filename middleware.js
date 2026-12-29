// Access gate for every page of the PRD site (Vercel Routing Middleware).
// A signed link from momento.web.id/admin/prd is exchanged for a signed cookie. The token format must match
// lib/server/prd-access.js in momento-wedding-app, and both projects need the same PRD_ACCESS_SECRET.
import { next } from "@vercel/functions";

const COOKIE = "__Host-momento_prd";
const OPEN_SESSION_SECONDS = 12 * 60 * 60;
const MIN_SECRET_LENGTH = 32;
const ADMIN_URL = "https://momento.web.id/admin/prd";

const encoder = new TextEncoder();
const hmacKey = (secret) =>
  crypto.subtle.importKey("raw", encoder.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);
const signedData = (payload) => encoder.encode(`momento-prd:${payload}`);
const toBase64Url = (buffer) =>
  btoa(String.fromCharCode(...new Uint8Array(buffer))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const fromBase64Url = (value) =>
  Uint8Array.from(atob(value.replace(/-/g, "+").replace(/_/g, "/")), (char) => char.charCodeAt(0));

/** Returns `{ kind, expires }` for a correctly signed, unexpired token, otherwise null. */
async function readToken(token, secret, kinds, now) {
  const match = /^([a-z]+)\.(\d{1,12})\.([A-Za-z0-9_-]{43})$/.exec(token ?? "");
  if (!match) return null;
  const [, kind, expires, signature] = match;
  if (!kinds.includes(kind) || Number(expires) <= now) return null;
  const valid = await crypto.subtle.verify("HMAC", await hmacKey(secret), fromBase64Url(signature), signedData(`${kind}.${expires}`));
  return valid ? { kind, expires: Number(expires) } : null;
}

async function createToken(kind, expires, secret) {
  const payload = `${kind}.${expires}`;
  return `${payload}.${toBase64Url(await crypto.subtle.sign("HMAC", await hmacKey(secret), signedData(payload)))}`;
}

function readCookie(request) {
  const prefix = `${COOKIE}=`;
  const pair = (request.headers.get("cookie") ?? "").split(/;\s*/).find((part) => part.startsWith(prefix));
  return pair?.slice(prefix.length);
}

function blocked(status, message) {
  const body = `<!doctype html>
<html lang="id">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>PRD Momento</title>
<style>
body { margin: 0; min-height: 100vh; display: grid; place-items: center; padding: 24px; box-sizing: border-box; background: #16130d; color: #f3ead6; font: 16px/1.6 system-ui, sans-serif; text-align: center; }
main { max-width: 360px; }
h1 { margin: 0 0 8px; font-size: 22px; }
p { margin: 0 0 24px; color: #bdb29a; }
a { display: inline-block; padding: 12px 20px; border-radius: 8px; background: #e6be61; color: #2a200e; font-weight: 650; text-decoration: none; }
</style>
</head>
<body>
<main>
<h1>PRD Momento terkunci</h1>
<p>${message}</p>
<a href="${ADMIN_URL}">Buka lewat halaman admin</a>
</main>
</body>
</html>`;
  return new Response(body, { status, headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" } });
}

export default async function middleware(request) {
  const secret = process.env.PRD_ACCESS_SECRET;
  // Fail closed: without a secret nothing is served.
  if (!secret || secret.length < MIN_SECRET_LENGTH) return blocked(503, "Akses belum dipasang di server.");

  const now = Math.floor(Date.now() / 1000);
  const session = await readToken(readCookie(request), secret, ["session"], now);
  const url = new URL(request.url);
  if (!url.searchParams.has("token")) {
    return session ? next() : blocked(401, "Link akses diperlukan.");
  }

  const link = await readToken(url.searchParams.get("token"), secret, ["open", "share"], now);
  if (!link && !session) return blocked(401, "Link akses tidak sah atau sudah kedaluwarsa. Minta link baru.");

  // Drop the token from the address bar and history.
  url.searchParams.delete("token");
  const headers = new Headers({ location: url.toString(), "cache-control": "no-store", "referrer-policy": "no-referrer" });
  if (link) {
    // A shared link never grants access beyond its own expiry.
    const expires = link.kind === "share" ? link.expires : now + OPEN_SESSION_SECONDS;
    const token = await createToken("session", expires, secret);
    headers.set("set-cookie", `${COOKIE}=${token}; Path=/; Max-Age=${expires - now}; HttpOnly; Secure; SameSite=Lax`);
  }
  return new Response(null, { status: 303, headers });
}
