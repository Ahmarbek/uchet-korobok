// API общей базы BoxCount. GET /api/state?since=N отдаёт изменения, POST /api/save пишет пачку целиком.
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
    headers.set("access-control-allow-headers", "content-type");
    headers.set("access-control-max-age", "86400");
  }
  return new Response(status === 204 ? null : JSON.stringify(body), { status, headers });
}

export async function boxcountApi(request: Request, db: D1Database | undefined): Promise<Response> {
  const url = new URL(request.url);
  if (request.method === "OPTIONS") return reply(request, null, 204);
  if (!db) return reply(request, { error: "no_db" }, 503);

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
