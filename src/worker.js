import { DurableObject } from "cloudflare:workers";
import html from "./index.html";

const NAME = /^[a-z0-9_]{3,20}$/;
const J = (o, s = 200) =>
  new Response(JSON.stringify(o), {
    status: s,
    headers: { "content-type": "application/json", "cache-control": "no-store" },
  });
const sha = async (s) =>
  [...new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s)))]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");

// One object per username: holds the account (public key + encrypted private key),
// live WebSocket connections, and a short-lived mailbox for offline delivery.
// Names starting with "rl:" are used as rate-limit counters.
export class User extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
    this.sql.exec("CREATE TABLE IF NOT EXISTS a(k TEXT PRIMARY KEY,v TEXT)");
    this.sql.exec("CREATE TABLE IF NOT EXISTS box(id INTEGER PRIMARY KEY AUTOINCREMENT,f TEXT,p TEXT,t INTEGER)");
  }
  g(k) {
    const r = [...this.sql.exec("SELECT v FROM a WHERE k=?", k)];
    return r.length ? r[0].v : null;
  }
  s(k, v) {
    this.sql.exec("INSERT OR REPLACE INTO a VALUES(?,?)", k, v);
  }
  async register(r) {
    if (this.g("h")) return false;
    this.s("h", await sha(r.k));
    this.s("pub", r.pub);
    this.s("enc", r.enc);
    this.s("n", r.n);
    return true;
  }
  async login(k) {
    const h = this.g("h");
    if (!h || h !== (await sha(k))) return null;
    return { pub: this.g("pub"), enc: this.g("enc") };
  }
  pub() {
    return this.g("pub");
  }
  async hit(max, win) {
    const now = Date.now();
    let w = (await this.ctx.storage.get("w")) || 0;
    let c = (await this.ctx.storage.get("c")) || 0;
    if (now - w > win * 1000) { w = now; c = 0; }
    c++;
    await this.ctx.storage.put({ w, c });
    if (c === 1) await this.ctx.storage.setAlarm(now + win * 1000 + 60000);
    return c <= max;
  }
  async alarm() {
    if (!this.g("h")) return void (await this.ctx.storage.deleteAll());
    this.sql.exec("DELETE FROM box WHERE t<?", Date.now() - 864e5);
    if ([...this.sql.exec("SELECT 1 FROM box LIMIT 1")].length)
      await this.ctx.storage.setAlarm(Date.now() + 36e5);
  }
  async deliver(f, p) {
    if (!this.g("h")) return false;
    const live = this.ctx.getWebSockets().filter((w) => (w.deserializeAttachment() || {}).ok);
    if (live.length) {
      const m = JSON.stringify({ t: "m", f, p, ts: Date.now() });
      live.forEach((w) => w.send(m));
    } else {
      this.sql.exec("INSERT INTO box(f,p,t) VALUES(?,?,?)", f, p, Date.now());
      await this.ctx.storage.setAlarm(Date.now() + 36e5);
    }
    return true;
  }
  async fetch() {
    if (this.ctx.getWebSockets().length > 5) return new Response("busy", { status: 429 });
    const pair = new WebSocketPair();
    this.ctx.acceptWebSocket(pair[1]);
    return new Response(null, { status: 101, webSocket: pair[0] });
  }
  async webSocketMessage(ws, raw) {
    if (typeof raw !== "string" || raw.length > 6000) return;
    let m;
    try { m = JSON.parse(raw); } catch { return; }
    const a = ws.deserializeAttachment() || {};
    if (m.t === "auth") {
      if (!(await this.login(String(m.k)))) {
        ws.send('{"t":"bad"}');
        return ws.close(1008, "auth");
      }
      ws.serializeAttachment({ ok: 1, c: 0, w: Date.now() });
      ws.send('{"t":"ready"}');
      for (const r of [...this.sql.exec("SELECT f,p,t FROM box ORDER BY id")])
        ws.send(JSON.stringify({ t: "m", f: r.f, p: r.p, ts: r.t }));
      this.sql.exec("DELETE FROM box"); // delivered -> gone from server
      return;
    }
    if (!a.ok || m.t !== "send") return;
    const now = Date.now();
    if (now - a.w > 10000) { a.w = now; a.c = 0; }
    a.c++;
    ws.serializeAttachment(a);
    if (a.c > 20) return ws.send('{"t":"slow"}');
    if (!NAME.test(m.to) || typeof m.p !== "string" || m.p.length > 4000) return;
    const ok = await this.env.USER.getByName(m.to).deliver(this.g("n"), m.p);
    ws.send(JSON.stringify({ t: "ack", ok }));
  }
  webSocketClose(ws, code) {
    try { ws.close(code); } catch {}
  }
}

const PAGE_HEADERS = {
  "content-type": "text/html; charset=utf-8",
  "cache-control": "no-store",
  "x-content-type-options": "nosniff",
  "referrer-policy": "no-referrer",
  "content-security-policy":
    "default-src 'self'; script-src 'self' 'unsafe-inline' https://challenges.cloudflare.com; " +
    "style-src 'unsafe-inline'; frame-src https://challenges.cloudflare.com; connect-src 'self' wss: ws:",
};

export default {
  async fetch(req, env) {
    const u = new URL(req.url), p = u.pathname;
    const ip = req.headers.get("CF-Connecting-IP") || "x";
    const rl = (k, n, w) => env.USER.getByName("rl:" + k + ip).hit(n, w);

    if (p === "/" || p === "/index.html") return new Response(html, { headers: PAGE_HEADERS });

    if (p === "/ws") {
      const n = u.searchParams.get("u") || "";
      if (!NAME.test(n) || req.headers.get("Upgrade") !== "websocket")
        return new Response("bad", { status: 400 });
      if (!(await rl("w", 60, 600))) return new Response("slow", { status: 429 });
      return env.USER.getByName(n).fetch(req);
    }
    if (p === "/api/config") return J({ site: env.TURNSTILE_SITEKEY || "" });
    if (p.startsWith("/api/user/")) {
      const n = p.slice(10);
      if (!NAME.test(n)) return J({ e: "bad" }, 400);
      if (!(await rl("u", 120, 600))) return J({ e: "slow" }, 429);
      const k = await env.USER.getByName(n).pub();
      return k ? J({ pub: k }) : J({ e: "none" }, 404);
    }
    if (req.method === "POST" && (p === "/api/register" || p === "/api/login")) {
      const raw = await req.text();
      if (raw.length > 6000) return J({ e: "big" }, 413);
      let b;
      try { b = JSON.parse(raw); } catch { return J({ e: "bad" }, 400); }
      if (!NAME.test(b.n) || typeof b.k !== "string") return J({ e: "bad" }, 400);
      const stub = env.USER.getByName(b.n);
      if (p === "/api/login") {
        if (!(await rl("l", 20, 600))) return J({ e: "slow" }, 429);
        const r = await stub.login(b.k);
        return r ? J(r) : J({ e: "wrong" }, 401);
      }
      if (!(await rl("r", 5, 3600))) return J({ e: "slow" }, 429);
      if (env.TURNSTILE_SECRET) {
        const f = new FormData();
        f.append("secret", env.TURNSTILE_SECRET);
        f.append("response", b.ts || "");
        f.append("remoteip", ip);
        const v = await (await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", { method: "POST", body: f })).json();
        if (!v.success) return J({ e: "bot" }, 403);
      }
      if (typeof b.pub !== "string" || typeof b.enc !== "string" || b.pub.length > 200 || b.enc.length > 2000)
        return J({ e: "bad" }, 400);
      const ok = await stub.register({ k: b.k, pub: b.pub, enc: b.enc, n: b.n });
      return ok ? J({ ok: 1 }) : J({ e: "taken" }, 409);
    }
    return new Response("not found", { status: 404 });
  },
};
