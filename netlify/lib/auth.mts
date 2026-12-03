// Accounts and sessions for R forma (same design as R Estimator).
// Users live in Netlify Blobs (store "rforma-auth"), passwords are scrypt-hashed, and the session is an
// HMAC-signed HttpOnly cookie. The signing secret is AUTH_SECRET if set, otherwise generated once and kept in the store.
import crypto from "node:crypto";
import { getStore } from "@netlify/blobs";

export const COOKIE = "rforma_session";
export const SESSION_DAYS = 30;
export const ADMIN_EMAILS = (Netlify.env.get("ADMIN_EMAILS") || "roeipaz@gmail.com,info@p-national.com")
  .split(",").map((s) => s.trim().toLowerCase()).filter(Boolean);

let _store: any = null; // injectable for tests
let _secret: string | null = null;
export function useStore(s: any) { _store = s; _secret = null; }
export function store() {
  if (_store) return _store;
  _store = getStore({ name: "rforma-auth", consistency: "strong" });
  return _store;
}
export async function getJSON(st: any, key: string) { return (await st.get(key, { type: "json" })) || null; }

async function secret() {
  const env = Netlify.env.get("AUTH_SECRET");
  if (env) return env;
  if (_secret) return _secret;
  const st = store();
  let s = await getJSON(st, "meta/secret");
  if (!s) {
    await st.setJSON("meta/secret", { v: crypto.randomBytes(48).toString("base64url") }, { onlyIfNew: true }).catch(() => {});
    s = await getJSON(st, "meta/secret");
  }
  _secret = s.v;
  return _secret as string;
}

export const normEmail = (e: unknown) => String(e || "").trim().toLowerCase();
export const validEmail = (e: string) => /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(e) && e.length <= 160;
export const userKey = (e: string) => "user/" + normEmail(e);

export function hashPassword(pw: string, salt?: string) {
  salt = salt || crypto.randomBytes(16).toString("base64url");
  const hash = crypto.scryptSync(String(pw), salt, 64, { N: 16384, r: 8, p: 1 }).toString("base64url");
  return { salt, hash };
}
export function checkPassword(pw: string, u: any) {
  const { hash } = hashPassword(pw, u.salt);
  const a = Buffer.from(hash), b = Buffer.from(u.hash || "");
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

const b64 = (o: unknown) => Buffer.from(JSON.stringify(o)).toString("base64url");
export async function signSession(u: any) {
  const body = b64({ e: u.email, n: u.name || "", r: u.role, x: Date.now() + SESSION_DAYS * 864e5 });
  const sig = crypto.createHmac("sha256", await secret()).update(body).digest("base64url");
  return body + "." + sig;
}
function readCookie(req: Request, name: string) {
  const h = req.headers.get("cookie") || "";
  const m = h.split(/;\s*/).find((p) => p.startsWith(name + "="));
  return m ? decodeURIComponent(m.slice(name.length + 1)) : "";
}
async function verifySession(req: Request) {
  const tok = readCookie(req, COOKIE);
  if (!tok || tok.indexOf(".") < 0) return null;
  const [body, sig] = tok.split(".");
  const want = crypto.createHmac("sha256", await secret()).update(body).digest("base64url");
  if (sig.length !== want.length || !crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(want))) return null;
  let s: any; try { s = JSON.parse(Buffer.from(body, "base64url").toString()); } catch { return null; }
  if (!s || !s.e || !(s.x > Date.now())) return null;
  return s;
}
export const sessionCookie = (token: string) =>
  `${COOKIE}=${encodeURIComponent(token)}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${SESSION_DAYS * 86400}`;
export const clearCookie = `${COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0`;

// The signed cookie must be valid AND the account must still be active (so disabling takes effect at once).
export async function requireUser(req: Request) {
  const s = await verifySession(req);
  if (!s) return null;
  const u = await getJSON(store(), userKey(s.e));
  if (!u) {
    const issued = s.x - SESSION_DAYS * 864e5;
    if (Date.now() - issued < 120000) return { email: s.e, name: s.n, role: s.r, status: "active", created: null };
    return null;
  }
  if (u.status !== "active") return null;
  return u;
}
