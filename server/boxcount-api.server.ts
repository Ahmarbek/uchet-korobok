// API общей базы BoxCount. GET /api/state?since=N отдаёт изменения, POST /api/save пишет пачку целиком.
// Оба требуют входа. POST /api/setup один раз задаёт общий пароль, /api/login выдаёт ключ устройства, /api/logout его отзывает.
import type { D1Database } from "@cloudflare/workers-types";

const ORIGINS = ["https://ahmarbek.github.io"];
const MAX_BODY = 500_000;
const MAX_OPS = 1000;

type Doc = Record<string, string | number>;
type Op = [c: string, id: string, data: Doc | null];

const str = (max: number, must = false) => (v: unknown) =>
  typeof v === "string" && v.length <= max && (!must || v.trim() !== "");
const qty = (v: unknown) => typeof v === "number" && Number.isFinite(v) && v >= 0 && v <= 1e9;
const ident = (v: unknown) => typeof v === "string" && /^[a-z0-9]{1,40}$/i.test(v);
const date = (v: unknown) => typeof v === "string" && /^\d{4}-\d{2}-\d{2}$/.test(v);
const kind = (v: unknown) => ["work", "in", "use", "print", "make"].includes(v as string);
const stamp = (v: unknown) => typeof v === "number" && Number.isFinite(v);

const FIELDS: Record<string, Record<string, (v: unknown) => boolean>> = {
  boxes: { firm: str(200, true), name: str(200), size: str(200) },
  mats: { name: str(200, true), unit: str(50, true) },
  moves: {
    kind, ref: ident, box: ident, date, at: stamp, note: str(1000),
    print: qty, make: qty, bad: qty, qty, sum: qty,
  },
};
const MUST: Record<string, string[]> = {
  boxes: ["firm"], mats: ["name", "unit"], moves: ["kind", "ref", "date"],
};

function cleanOp(raw: unknown): Op | null {
  if (!Array.isArray(raw) || raw.length !== 3) return null;
  const [c, id, data] = raw as unknown[];
  if (typeof c !== "string" || !Object.hasOwn(FIELDS, c) || !ident(id)) return null;
  if (data === null) return [c, id as string, null];
  if (typeof data !== "object" || Array.isArray(data)) return null;
  const out: Doc = {};
  for (const [k, v] of Object.entries(data as object)) {
    if (k === "sample") continue;
    if (!Object.hasOwn(FIELDS[c], k) || !FIELDS[c][k](v)) return null;
    out[k] = v as string | number;
  }
  return MUST[c].every((k) => k in out) ? [c, id as string, out] : null;
}

function reply(request: Request, body: unknown, status = 200): Response {
  const headers = new Headers({
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
    vary: "Origin",
  });
  const origin = request.headers.get("origin");
  if (origin && ORIGINS.includes(origin)) {
    headers.set("access-control-allow-origin", origin);
    headers.set("access-control-allow-methods", "GET, POST");
    headers.set("access-control-allow-headers", "content-type, authorization");
    headers.set("access-control-max-age", "86400");
  }
  return new Response(status === 204 ? null : JSON.stringify(body), { status, headers });
}

const hex = (b: ArrayBuffer | Uint8Array) =>
  Array.from(new Uint8Array(b), (x) => x.toString(16).padStart(2, "0")).join("");
const randomHex = (n: number) => hex(crypto.getRandomValues(new Uint8Array(n)));
const sha256 = async (t: string) => hex(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(t)));

async function hashPassword(password: string, salt: string): Promise<string> {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey("raw", enc.encode(password.normalize("NFKC")), "PBKDF2", false, ["deriveBits"]);
  // 100 000 это предел Cloudflare Workers
  return hex(await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: enc.encode(salt), iterations: 100_000 }, key, 256));
}

function sameHash(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}

const WINDOW = 15 * 60_000;
// Попытка считается до проверки пароля, поэтому параллельные запросы лимит не обходят
async function tooMany(db: D1Database, key: string, max: number): Promise<boolean> {
  const now = Date.now();
  const row = await db.prepare(
    "INSERT INTO tries (k, n, since) VALUES (?1, 1, ?2) ON CONFLICT (k) DO UPDATE SET n = CASE WHEN since < ?3 THEN 1 ELSE n + 1 END, since = CASE WHEN since < ?3 THEN ?2 ELSE since END RETURNING n",
  ).bind(key, now, now - WINDOW).first<{ n: number }>();
  return (row?.n ?? 0) > max;
}

async function newSession(db: D1Database): Promise<string> {
  const token = randomHex(32);
  await db.prepare("INSERT INTO sessions (token) VALUES (?1)").bind(await sha256(token)).run();
  return token;
}

const bearer = (request: Request) => /^Bearer ([0-9a-f]{64})$/.exec(request.headers.get("authorization") ?? "")?.[1];

async function auth(request: Request, db: D1Database, path: string, ownOrigin: string): Promise<Response> {
  const origin = request.headers.get("origin");
  if (origin && origin !== ownOrigin && !ORIGINS.includes(origin)) return reply(request, { error: "origin" }, 403);
  if (!request.headers.get("content-type")?.startsWith("application/json")) return reply(request, { error: "type" }, 415);
  if (path === "/api/logout") {
    const token = bearer(request);
    if (token) await db.prepare("DELETE FROM sessions WHERE token = ?1").bind(await sha256(token)).run();
    return reply(request, { ok: true });
  }
  const text = await request.text();
  let password: unknown;
  try {
    password = text.length <= 2000 ? JSON.parse(text)?.password : null;
  } catch {
    return reply(request, { error: "json" }, 400);
  }
  if (typeof password !== "string" || password.length > 200) return reply(request, { error: "invalid" }, 400);
  const saved = await db.prepare("SELECT salt, hash FROM auth WHERE id = 1").first<{ salt: string; hash: string }>();

  if (path === "/api/setup") {
    if (saved) return reply(request, { error: "taken" }, 409);
    if (password.length < 8) return reply(request, { error: "short" }, 400);
    const salt = randomHex(16);
    const done = await db.prepare("INSERT INTO auth (id, salt, hash) VALUES (1, ?1, ?2) ON CONFLICT (id) DO NOTHING RETURNING id")
      .bind(salt, await hashPassword(password, salt)).first();
    return done ? reply(request, { token: await newSession(db) }) : reply(request, { error: "taken" }, 409);
  }

  if (!saved) return reply(request, { error: "login", setup: true }, 401);
  const ip = "ip:" + (request.headers.get("cf-connecting-ip") ?? "unknown");
  if ((await tooMany(db, ip, 10)) || (await tooMany(db, "all", 200))) return reply(request, { error: "wait" }, 429);
  if (!sameHash(await hashPassword(password, saved.salt), saved.hash)) return reply(request, { error: "wrong" }, 403);
  await db.prepare("DELETE FROM tries WHERE k = ?1").bind(ip).run();
  return reply(request, { token: await newSession(db) });
}

export async function boxcountApi(request: Request, db: D1Database | undefined): Promise<Response> {
  const url = new URL(request.url);
  if (request.method === "OPTIONS") return reply(request, null, 204);
  if (!db) return reply(request, { error: "no_db" }, 503);

  if (request.method === "POST" && ["/api/setup", "/api/login", "/api/logout"].includes(url.pathname)) {
    return auth(request, db, url.pathname, url.origin);
  }

  const token = bearer(request);
  const known = token && (await db.prepare("SELECT 1 FROM sessions WHERE token = ?1").bind(await sha256(token)).first());
  if (!known) {
    const has = await db.prepare("SELECT 1 FROM auth WHERE id = 1").first();
    return reply(request, { error: "login", setup: !has }, 401);
  }

  if (url.pathname === "/api/state" && request.method === "GET") {
    const n = Number(url.searchParams.get("since"));
    const since = Number.isSafeInteger(n) && n > 0 ? n : 0;
    // Если база новее телефона, отдаём разницу; если телефон «из будущего», отдаём всё заново
    const [meta, docs] = await db.batch<Record<string, unknown>>([
      db.prepare("SELECT v FROM meta WHERE k = 'rev'"),
      db.prepare(
        "SELECT c, id, data FROM docs WHERE rev > CASE WHEN ?1 > (SELECT v FROM meta WHERE k = 'rev') THEN 0 ELSE ?1 END",
      ).bind(since),
    ]);
    const rev = Number(meta.results[0]?.v ?? 0);
    return reply(request, {
      rev,
      full: since === 0 || since > rev,
      docs: docs.results.map((d) => [d.c, d.id, d.data === null ? null : JSON.parse(d.data as string)]),
    });
  }

  if (url.pathname === "/api/save" && request.method === "POST") {
    const origin = request.headers.get("origin");
    if (origin && origin !== url.origin && !ORIGINS.includes(origin)) return reply(request, { error: "origin" }, 403);
    if (!request.headers.get("content-type")?.startsWith("application/json")) return reply(request, { error: "type" }, 415);
    if (Number(request.headers.get("content-length")) > MAX_BODY) return reply(request, { error: "too_big" }, 413);
    const text = await request.text();
    if (text.length > MAX_BODY) return reply(request, { error: "too_big" }, 413);
    let body: { ops?: unknown; onlyNew?: unknown } | null;
    try {
      body = JSON.parse(text);
    } catch {
      return reply(request, { error: "json" }, 400);
    }
    if (!Array.isArray(body?.ops) || !body.ops.length || body.ops.length > MAX_OPS) return reply(request, { error: "ops" }, 400);
    const ops = body.ops.map(cleanOp);
    if (ops.includes(null)) return reply(request, { error: "invalid" }, 400);
    const json = JSON.stringify(ops);
    const onlyNew = body.onlyNew === true;
    const bump = db.prepare("UPDATE meta SET v = v + 1 WHERE k = 'rev'");
    const pick =
      "SELECT json_extract(value,'$[0]'), json_extract(value,'$[1]'), json_extract(value,'$[2]'), (SELECT v FROM meta WHERE k='rev') FROM json_each(?1) WHERE true";
    const read = db.prepare("SELECT v FROM meta WHERE k = 'rev'");
    const steps = onlyNew
      ? [bump, db.prepare(`INSERT INTO docs (c,id,data,rev) ${pick} ON CONFLICT (c,id) DO NOTHING`).bind(json), read]
      : [
          bump,
          db.prepare(
            "INSERT INTO history (c,id,data,rev) SELECT d.c, d.id, d.data, d.rev FROM docs d WHERE (d.c, d.id) IN (SELECT json_extract(value,'$[0]'), json_extract(value,'$[1]') FROM json_each(?1))",
          ).bind(json),
          db.prepare(
            `INSERT INTO docs (c,id,data,rev) ${pick} ON CONFLICT (c,id) DO UPDATE SET data = excluded.data, rev = excluded.rev`,
          ).bind(json),
          read,
        ];
    const res = await db.batch<{ v: number }>(steps); // D1 выполняет пачку одной транзакцией
    return reply(request, { rev: res[res.length - 1].results[0].v });
  }
  return reply(request, { error: "not_found" }, 404);
}
