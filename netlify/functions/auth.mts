// Sign in / request access / sign out / who am I / admin user management.
import type { Config } from "@netlify/functions";
import * as A from "../lib/auth.mts";

const MAX_FAILS = 8, LOCK_MIN = 15;
const json = (code: number, obj: unknown, cookie?: string) => {
  const h = new Headers({ "content-type": "application/json", "cache-control": "no-store" });
  if (cookie) h.set("set-cookie", cookie);
  return new Response(JSON.stringify(obj), { status: code, headers: h });
};
const pub = (u: any) => ({ email: u.email, name: u.name, company: u.company || "", role: u.role, status: u.status, created: u.created, lastLogin: u.lastLogin || null });
const pwOk = (p: unknown): p is string => typeof p === "string" && p.length >= 8 && p.length <= 200;

export default async (req: Request) => {
  try {
    const st = A.store();
    if (req.method === "GET") {
      const u = await A.requireUser(req);
      return u ? json(200, { user: pub(u) }) : json(401, { error: "Not signed in" });
    }
    if (req.method !== "POST") return json(405, { error: "Method not allowed" });
    let b: any; try { b = JSON.parse((await req.text()) || "{}"); } catch { return json(400, { error: "Bad request" }); }
    const action = b.action;

    if (action === "logout") return json(200, { ok: true }, A.clearCookie);

    if (action === "signup") {
      const email = A.normEmail(b.email), name = String(b.name || "").trim().slice(0, 80), company = String(b.company || "").trim().slice(0, 120);
      if (!name) return json(400, { error: "Enter your name" });
      if (!A.validEmail(email)) return json(400, { error: "Enter a valid email" });
      if (!pwOk(b.password)) return json(400, { error: "Password must be at least 8 characters" });
      if (await A.getJSON(st, A.userKey(email))) return json(409, { error: "An account with this email already exists — sign in instead" });
      const isAdmin = A.ADMIN_EMAILS.includes(email);
      const { salt, hash } = A.hashPassword(b.password);
      const u: any = { email, name, company, salt, hash, role: isAdmin ? "admin" : "user", status: isAdmin ? "active" : "pending", created: new Date().toISOString() };
      await st.setJSON(A.userKey(email), u, { onlyIfNew: true });
      if (!isAdmin) return json(200, { pending: true, message: "Request received. You can sign in as soon as P National approves your account." });
      u.lastLogin = new Date().toISOString(); await st.setJSON(A.userKey(email), u);
      return json(200, { user: pub(u) }, A.sessionCookie(await A.signSession(u)));
    }

    if (action === "login") {
      const email = A.normEmail(b.email);
      const u = await A.getJSON(st, A.userKey(email));
      const bad = () => json(401, { error: "Wrong email or password" });
      if (!u) { A.hashPassword(String(b.password || "")); return bad(); }
      if (u.lockUntil && u.lockUntil > Date.now()) return json(429, { error: "Too many attempts — try again in " + Math.ceil((u.lockUntil - Date.now()) / 60000) + " min" });
      if (!A.checkPassword(String(b.password || ""), u)) {
        u.fails = (u.fails || 0) + 1;
        if (u.fails >= MAX_FAILS) { u.lockUntil = Date.now() + LOCK_MIN * 60000; u.fails = 0; }
        await st.setJSON(A.userKey(email), u);
        return bad();
      }
      if (u.status === "pending") return json(403, { error: "Your account is waiting for approval." });
      if (u.status !== "active") return json(403, { error: "This account is disabled. Contact P National." });
      u.fails = 0; u.lockUntil = null; u.lastLogin = new Date().toISOString();
      await st.setJSON(A.userKey(email), u);
      return json(200, { user: pub(u) }, A.sessionCookie(await A.signSession(u)));
    }

    const me: any = await A.requireUser(req);
    if (!me) return json(401, { error: "Not signed in" });

    if (action === "password") {
      if (!A.checkPassword(String(b.current || ""), me)) return json(401, { error: "Current password is wrong" });
      if (!pwOk(b.password)) return json(400, { error: "Password must be at least 8 characters" });
      Object.assign(me, A.hashPassword(b.password)); await st.setJSON(A.userKey(me.email), me);
      return json(200, { ok: true });
    }

    if (me.role !== "admin") return json(403, { error: "Admins only" });
    if (action === "list") {
      const { blobs } = await st.list({ prefix: "user/" });
      const users: any[] = [];
      for (const x of blobs) { const u = await A.getJSON(st, x.key); if (u) users.push(pub(u)); }
      users.sort((a, b) => (a.status === "pending" ? 0 : 1) - (b.status === "pending" ? 0 : 1) || String(b.created).localeCompare(String(a.created)));
      return json(200, { users });
    }
    const target = A.normEmail(b.email);
    const u = await A.getJSON(st, A.userKey(target));
    if (!u) return json(404, { error: "No such user" });
    if (target === me.email && action !== "reset") return json(400, { error: "You cannot change your own access here" });
    if (action === "set") {
      if (b.status && ["active", "pending", "disabled"].includes(b.status)) u.status = b.status;
      if (b.role && ["admin", "user"].includes(b.role)) u.role = b.role;
      await st.setJSON(A.userKey(target), u); return json(200, { user: pub(u) });
    }
    if (action === "reset") {
      if (!pwOk(b.password)) return json(400, { error: "Password must be at least 8 characters" });
      Object.assign(u, A.hashPassword(b.password), { fails: 0, lockUntil: null });
      await st.setJSON(A.userKey(target), u); return json(200, { ok: true });
    }
    if (action === "delete") { await st.delete(A.userKey(target)); return json(200, { ok: true }); }
    return json(400, { error: "Unknown action" });
  } catch (e) {
    console.error("auth error", e);
    return json(500, { error: "Sign-in service error" });
  }
};

export const config: Config = { path: "/api/auth", method: ["GET", "POST"] };
