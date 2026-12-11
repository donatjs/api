/**
 * Cloudflare Worker — Universal CRUD API
 * Prinsip: Modular · DRY · Reuse · Scalable · Zero Dependency
 * Auth   : HMAC-SHA256 token (JWT-like, tanpa library)
 * DB     : Cloudflare D1
 * Output : JSON
 *
 * Routing pattern:
 *   POST   /auth/login          → dapat token (body: {email, password}; peran dari tabel pengguna)
 *   GET    /:table              → list semua baris
 *   GET    /:table/:id          → satu baris
 *   POST   /:table              → insert baris baru
 *   PUT    /:table/:id          → update baris
 *   DELETE /:table/:id          → hapus baris
 *   GET    /verifikasi/:token   → publik: cek keaslian sertifikat (token acak; nomor hanya bila VERIFIKASI_NOMOR="1")
 *   GET    /profil/:slug        → publik: profil peserta yang diaktifkan sendiri + sertifikat terbit
 *   PUT    /saya/publik         → peserta (login): aktif/nonaktifkan profil publik sendiri
 *   GET    /backup              → admin: unduh backup seluruh database (JSON)
 *   POST   /restore?konfirmasi=ya → admin: pulihkan dari JSON backup (MENIMPA seluruh database)
 *
 * Config wajib di wrangler.toml:
 *   [vars]
 *   (JWT_SECRET: wrangler secret put JWT_SECRET)
 *   ACL, HIDDEN_COLS, USER_TABLE: lihat bagian 4 dan 6
 *   ALLOWED_TABLES = "users,products,orders"   ← whitelist tabel
 *
 *   [[d1_databases]]
 *   binding = "DB"
 *   database_name = "nama-db-kamu"
 *   database_id   = "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
 */

// ─────────────────────────────────────────────
// 1. UTILITAS RESPONSE
// ─────────────────────────────────────────────

const json = (data, status = 200) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json" },
  });

const ok      = (data, meta = {})  => json({ ok: true,  data, ...meta });
const err     = (msg,  status = 400) => json({ ok: false, error: msg }, status);
const noAuth  = ()                  => err("Unauthorized", 401);
const notFound = (msg = "Not found") => err(msg, 404);

// ─────────────────────────────────────────────
// 2. HMAC-SHA256 TOKEN (JWT-like, zero dep)
// ─────────────────────────────────────────────

const encoder = new TextEncoder();

async function hmacSign(secret, data) {
  const key = await crypto.subtle.importKey(
    "raw", encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" }, false, ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, encoder.encode(data));
  return btoa(String.fromCharCode(...new Uint8Array(sig)))
    .replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");
}

async function createToken(payload, secret, ttlSeconds = 86400) {
  const header  = b64url(JSON.stringify({ alg: "HS256", typ: "JWT" }));
  const body    = b64url(JSON.stringify({ ...payload, exp: Math.floor(Date.now() / 1000) + ttlSeconds }));
  const sig     = await hmacSign(secret, `${header}.${body}`);
  return `${header}.${body}.${sig}`;
}

async function verifyToken(token, secret) {
  if (!token) return null;
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  const [header, body, sig] = parts;
  const expected = await hmacSign(secret, `${header}.${body}`);
  if (sig !== expected) return null;
  const payload = JSON.parse(atob(body.replace(/-/g, "+").replace(/_/g, "/")));
  if (payload.exp < Math.floor(Date.now() / 1000)) return null; // expired
  return payload;
}

const b64url = (str) =>
  btoa(str).replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");

// ─────────────────────────────────────────────
// 3. MIDDLEWARE: AUTH
// ─────────────────────────────────────────────

async function authenticate(request, secret) {
  const auth = request.headers.get("Authorization") || "";
  const token = auth.startsWith("Bearer ") ? auth.slice(7) : null;
  return verifyToken(token, secret);
}

// ─────────────────────────────────────────────
// 4. WHITELIST GUARD, PASSWORD, ACL PER PERAN
// ─────────────────────────────────────────────

function allowedTable(table, env) {
  const tables = (env.ALLOWED_TABLES || "").split(",").map(t => t.trim());
  return tables.includes(table);
}

const list = (s) => (s || "").split(",").map(t => t.trim()).filter(Boolean);

// Hash password: PBKDF2-SHA256, 100.000 iterasi (batas Workers), salt acak per akun. Disimpan sebagai hex.
const toHex = (buf) => [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, "0")).join("");
const newSalt = () => toHex(crypto.getRandomValues(new Uint8Array(16)));

async function hashPassword(password, saltHex) {
  const key  = await crypto.subtle.importKey("raw", encoder.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt: encoder.encode(saltHex), iterations: 100000 }, key, 256);
  return toHex(bits);
}

function safeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

/**
 * ACL per peran (env.ACL, JSON). Tanpa ACL: semua pengguna yang login boleh semuanya (perilaku lama).
 *   "admin": "*"
 *   "dosen": { "read": { "*": "*", "pengguna": "id=uid" }, "write": ["tabel1", "tabel2"] }
 * Aturan baca per tabel: "*" = semua baris; "kolom=uid" atau "kolom=pid" = hanya baris yang kolomnya
 * sama dengan id pengguna (uid) atau id peserta tertaut (pid) milik token. Tabel tanpa aturan = ditolak.
 * Hasil: null (ditolak) | "*" | { col, val }
 */
function access(env, user, table, op) {
  let acl = null;
  try { acl = env.ACL ? JSON.parse(env.ACL) : null; } catch { return null; }
  if (!acl) return "*";
  const r = acl[user.role];
  if (!r) return null;
  if (r === "*") return "*";
  if (op === "write") return r.write === "*" || (Array.isArray(r.write) && r.write.includes(table)) ? "*" : null;
  const rd = r.read;
  if (rd === "*") return "*";
  const v = rd && (table in rd ? rd[table] : rd["*"]);
  if (!v) return null;
  if (v === "*") return "*";
  const [col, claim] = String(v).split("=");
  const val = user[claim];
  return val == null || val === "" ? null : { col, val };
}

const SQL_ERR = /CHECK|UNIQUE|FOREIGN KEY|NOT NULL|constraint/i;

// ─────────────────────────────────────────────
// 5. QUERY BUILDER — GENERIK UNTUK SEMUA TABEL
//    Nama kolom selalu divalidasi terhadap skema tabel (PRAGMA) sebelum masuk SQL.
// ─────────────────────────────────────────────

const db = {
  /** Daftar kolom tabel (tabel sudah lolos whitelist) */
  async columns(d1, table) {
    const { results } = await d1.prepare(`PRAGMA table_info(${table})`).all();
    return results.map(c => c.name);
  },

  /** SELECT * FROM :table WHERE id = ? [AND kolom = ?] */
  async findOne(d1, table, id, where = {}) {
    const keys = Object.keys(where);
    const extra = keys.map(k => ` AND ${k} = ?`).join("");
    const { results } = await d1.prepare(
      `SELECT * FROM ${table} WHERE id = ?${extra} LIMIT 1`
    ).bind(id, ...Object.values(where)).all();
    return results[0] ?? null;
  },

  /** SELECT * FROM :table dengan optional filter, sort, pagination */
  async findAll(d1, table, { where = {}, orderBy = "id", dir = "ASC", page = 1, limit = 20 } = {}) {
    const keys   = Object.keys(where);
    const clause = keys.length
      ? "WHERE " + keys.map(k => `${k} = ?`).join(" AND ")
      : "";
    const offset = (Number(page) - 1) * Number(limit);
    const sql    = `SELECT * FROM ${table} ${clause} ORDER BY ${orderBy} ${dir} LIMIT ? OFFSET ?`;
    const vals   = [...Object.values(where), Number(limit), offset];
    const { results } = await d1.prepare(sql).bind(...vals).all();
    const count = await d1.prepare(`SELECT COUNT(*) as n FROM ${table} ${clause}`)
      .bind(...Object.values(where)).first("n");
    return { rows: results, total: count, page: Number(page), limit: Number(limit) };
  },

  /** INSERT INTO :table (cols) VALUES (?) */
  async insert(d1, table, body) {
    const keys   = Object.keys(body);
    const cols   = keys.join(", ");
    const placeh = keys.map(() => "?").join(", ");
    const vals   = Object.values(body);
    const res    = await d1.prepare(
      `INSERT INTO ${table} (${cols}) VALUES (${placeh})`
    ).bind(...vals).run();
    return res.meta?.last_row_id ?? null;
  },

  /** UPDATE :table SET col=? WHERE id=? */
  async update(d1, table, id, body) {
    const keys   = Object.keys(body);
    if (!keys.length) return false;
    const sets   = keys.map(k => `${k} = ?`).join(", ");
    const vals   = [...Object.values(body), id];
    const res    = await d1.prepare(
      `UPDATE ${table} SET ${sets} WHERE id = ?`
    ).bind(...vals).run();
    return res.meta?.changes > 0;
  },

  /** DELETE FROM :table WHERE id=? */
  async remove(d1, table, id) {
    const res = await d1.prepare(`DELETE FROM ${table} WHERE id = ?`).bind(id).run();
    return res.meta?.changes > 0;
  },
};

// ─────────────────────────────────────────────
// 6. ROUTE HANDLER: AUTH
//    Login memakai tabel pengguna (env.USER_TABLE, bawaan "pengguna"): email + password.
//    Token memuat peran (role), id pengguna (uid), dan id peserta tertaut (pid).
//    Bila tabel pengguna tidak ada / email tidak ditemukan, jatuh ke akun tunggal
//    ADMIN_USER + ADMIN_PASS (hanya aktif bila keduanya diisi) agar aplikasi lain tetap jalan.
// ─────────────────────────────────────────────

async function handleAuth(request, env) {
  if (request.method !== "POST")
    return err("Method not allowed", 405);

  const body = await request.json().catch(() => ({}));
  const rawUser  = String(body.email ?? body.username ?? "").trim();
  const password = String(body.password ?? "");
  if (!rawUser || !password) return err("Email dan password wajib diisi", 400);

  const userTable = env.USER_TABLE || "pengguna";
  if (allowedTable(userTable, env)) {
    let row = null;
    try {
      row = await env.DB.prepare(
        `SELECT id, nama, email, peran, peserta_id, status, sandi_salt, sandi_hash
           FROM ${userTable} WHERE lower(email) = ? LIMIT 1`
      ).bind(rawUser.toLowerCase()).first();
    } catch { row = null; }

    if (row) {
      const h  = await hashPassword(password, row.sandi_salt || "");
      const valid = row.sandi_hash && safeEqual(h, row.sandi_hash) && row.status === "Aktif";
      if (!valid) return err("Invalid credentials", 401);
      const token = await createToken(
        { sub: row.email, role: row.peran, uid: row.id, pid: row.peserta_id ?? null }, env.JWT_SECRET);
      return ok({ token, user: { id: row.id, nama: row.nama, email: row.email, peran: row.peran, peserta_id: row.peserta_id ?? null } });
    }
  }

  if (env.ADMIN_USER && env.ADMIN_PASS && rawUser === env.ADMIN_USER && password === env.ADMIN_PASS) {
    const token = await createToken({ sub: rawUser, role: "admin" }, env.JWT_SECRET);
    return ok({ token, user: { nama: rawUser, email: rawUser, peran: "admin" } });
  }
  return err("Invalid credentials", 401);
}

// ─────────────────────────────────────────────
// 7. ROUTE HANDLER: CRUD GENERIK
// ─────────────────────────────────────────────

const PASS_RE = /^(?=.*[A-Za-z])(?=.*\d).{8,}$/;

async function handleCrud(request, env, table, id) {
  if (!allowedTable(table, env))
    return notFound(`Table '${table}' not found`);

  const user = await authenticate(request, env.JWT_SECRET);
  if (!user) return noAuth();

  const method = request.method;
  const rule = access(env, user, table, method === "GET" ? "read" : "write");
  if (!rule) return err("Forbidden", 403);
  const where = rule === "*" ? {} : { [rule.col]: rule.val };

  const hidden = list(env.HIDDEN_COLS);
  const cols   = await db.columns(env.DB, table);
  const strip  = (row) => { if (row) for (const h of hidden) delete row[h]; return row; };

  // validasi isi body: hanya kolom nyata, bukan kolom tersembunyi; "sandi" → hash (tabel pengguna saja)
  const prepare = async (body, creating) => {
    delete body.id;
    if (table === "sertifikat") delete body.token; // token verifikasi dibuat server, tidak bisa diubah klien
    for (const k of Object.keys(body)) {
      if (!cols.includes(k) && !(k === "sandi" && table === (env.USER_TABLE || "pengguna"))) return `Kolom tidak dikenal: ${k}`;
      if (hidden.includes(k)) return `Kolom tidak dikenal: ${k}`;
    }
    if (table === (env.USER_TABLE || "pengguna")) {
      const sandi = body.sandi;
      delete body.sandi;
      if (sandi !== undefined && sandi !== null && sandi !== "") {
        if (!PASS_RE.test(String(sandi))) return "Password minimal 8 karakter, berisi huruf dan angka";
        body.sandi_salt = newSalt();
        body.sandi_hash = await hashPassword(String(sandi), body.sandi_salt);
      } else if (creating) return "Password wajib diisi untuk pengguna baru";
    }
    return null;
  };

  // LIST
  if (method === "GET" && !id) {
    const url    = new URL(request.url);
    const page   = Math.max(1, parseInt(url.searchParams.get("page"), 10) || 1);
    const limit  = Math.min(1000, Math.max(1, parseInt(url.searchParams.get("limit"), 10) || 20));
    const orderQ = url.searchParams.get("orderBy") || "id";
    const order  = cols.includes(orderQ) && !hidden.includes(orderQ) ? orderQ : "id";
    const dir    = (url.searchParams.get("dir") || "ASC").toUpperCase() === "DESC" ? "DESC" : "ASC";
    const result = await db.findAll(env.DB, table, { where, orderBy: order, dir, page, limit });
    return ok(result.rows.map(strip), { total: result.total, page: result.page, limit: result.limit });
  }

  // DETAIL
  if (method === "GET" && id) {
    const row = await db.findOne(env.DB, table, id, where);
    return row ? ok(strip(row)) : notFound();
  }

  // CREATE
  if (method === "POST") {
    const body = await request.json().catch(() => ({}));
    if (!Object.keys(body).length) return err("Body tidak boleh kosong");
    const bad = await prepare(body, true);
    if (bad) return err(bad);
    if (table === "sertifikat") body.token = randHex(12);
    const newId = await db.insert(env.DB, table, body);
    return ok({ id: newId }, { status: 201 });
  }

  // UPDATE
  if (method === "PUT" && id) {
    const body = await request.json().catch(() => ({}));
    const bad = await prepare(body, false);
    if (bad) return err(bad);
    const changed = await db.update(env.DB, table, id, body);
    return changed ? ok({ updated: true }) : notFound();
  }

  // DELETE
  if (method === "DELETE" && id) {
    const deleted = await db.remove(env.DB, table, id);
    return deleted ? ok({ deleted: true }) : notFound();
  }

  return err("Method not allowed", 405);
}

// ─────────────────────────────────────────────
// 7b. ENDPOINT PUBLIK: verifikasi sertifikat, profil peserta, dan PUT /saya/publik
//     Tabel pendukung dari migrasi-1.sql (sertifikat.token, peserta.slug/publik, batas_laju).
// ─────────────────────────────────────────────

const randHex = (n) => toHex(crypto.getRandomValues(new Uint8Array(n)));
const segmen  = (s) => { try { return decodeURIComponent(s || "").trim(); } catch { return ""; } };
const slugify = (s) => String(s || "").normalize("NFD").replace(/[̀-ͯ]/g, "").toLowerCase()
  .replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 30) || "peserta";
const noStore = (res) => { res.headers.set("Cache-Control", "no-store"); return res; };

// Pembatas laju per IP (jendela tetap). true = melebihi batas.
async function terlaluBanyak(request, env, bucket, max = 30, detik = 60) {
  const ip = request.headers.get("CF-Connecting-IP") || "anon";
  const jendela = Math.floor(Date.now() / 1000 / detik);
  const row = await env.DB.prepare(
    `INSERT INTO batas_laju (kunci, jendela, n) VALUES (?, ?, 1)
       ON CONFLICT(kunci) DO UPDATE SET
         n = CASE WHEN jendela = excluded.jendela THEN n + 1 ELSE 1 END,
         jendela = excluded.jendela
       RETURNING n`
  ).bind(`${bucket}:${ip}`, jendela).first();
  return !!row && row.n > max;
}

async function handleVerifikasi(request, env, kode) {
  if (request.method !== "GET") return err("Method not allowed", 405);
  kode = segmen(kode);
  if (!kode || kode.length > 64) return notFound("Sertifikat tidak ditemukan");
  if (await terlaluBanyak(request, env, "v")) return err("Terlalu banyak permintaan. Coba lagi sebentar lagi.", 429);
  // Utama: token acak (tidak bisa ditebak). Nomor berurutan hanya bila dibuka eksplisit, karena memudahkan pencacahan nama pemegang.
  const lewatNomor = env.VERIFIKASI_NOMOR === "1";
  const row = await env.DB.prepare(
    `SELECT s.nomor, s.tgl, s.status, p.nama AS peserta, u.nama AS ujian
       FROM sertifikat s
       JOIN peserta p ON p.id = s.peserta_id
       JOIN ujian   u ON u.id = s.ujian_id
      WHERE (s.token <> '' AND s.token = ?)${lewatNomor ? " OR s.nomor = ?" : ""}
      LIMIT 1`
  ).bind(...(lewatNomor ? [kode.toLowerCase(), kode.toUpperCase()] : [kode.toLowerCase()])).first();
  return row ? noStore(ok(row)) : notFound("Sertifikat tidak ditemukan");
}

async function handleProfil(request, env, slug) {
  if (request.method !== "GET") return err("Method not allowed", 405);
  slug = segmen(slug).toLowerCase();
  if (!slug || slug.length > 64) return notFound("Profil tidak tersedia");
  if (await terlaluBanyak(request, env, "p")) return err("Terlalu banyak permintaan. Coba lagi sebentar lagi.", 429);
  const p = await env.DB.prepare(
    "SELECT id, nama FROM peserta WHERE slug = ? AND slug <> '' AND publik = 'Ya' AND status = 'Aktif' LIMIT 1"
  ).bind(slug).first();
  if (!p) return notFound("Profil tidak tersedia");
  const { results } = await env.DB.prepare(
    `SELECT s.nomor, s.tgl, s.token, u.nama AS ujian
       FROM sertifikat s JOIN ujian u ON u.id = s.ujian_id
      WHERE s.peserta_id = ? AND s.status = 'Terbit' AND s.token <> ''
      ORDER BY s.tgl DESC, s.id DESC`
  ).bind(p.id).all();
  return noStore(ok({ nama: p.nama, sertifikat: results }));
}

// Peserta (login) mengaktifkan / mematikan profil publiknya sendiri
async function handleSaya(request, env, sub) {
  if (sub !== "publik") return notFound();
  if (request.method !== "PUT") return err("Method not allowed", 405);
  const user = await authenticate(request, env.JWT_SECRET);
  if (!user) return noAuth();
  if (!user.pid) return err("Akun ini tidak tertaut ke data peserta", 403);
  const body  = await request.json().catch(() => ({}));
  const aktif = body.publik === true || body.publik === "Ya";
  const p = await env.DB.prepare("SELECT id, nama, slug FROM peserta WHERE id = ?").bind(user.pid).first();
  if (!p) return notFound("Peserta tidak ditemukan");
  let slug = p.slug || "";
  for (let i = 0; aktif && !slug && i < 5; i++) {
    const calon = `${slugify(p.nama)}-${randHex(2)}`;
    try { await env.DB.prepare("UPDATE peserta SET slug = ? WHERE id = ?").bind(calon, p.id).run(); slug = calon; }
    catch (e) { if (!SQL_ERR.test(String(e && e.message))) throw e; }
  }
  if (aktif && !slug) return err("Gagal membuat alamat profil, coba lagi", 500);
  await env.DB.prepare("UPDATE peserta SET publik = ? WHERE id = ?").bind(aktif ? "Ya" : "Tidak", p.id).run();
  return ok({ publik: aktif, slug });
}

// ─────────────────────────────────────────────
// 7c. BACKUP & RESTORE DATABASE (khusus peran admin)
//     GET  /backup                    → unduh seluruh skema + data sebagai JSON
//     POST /restore?konfirmasi=ya     → body = JSON hasil /backup; MENIMPA seluruh isi database
//     Backup memuat semua tabel (termasuk hash sandi), jadi simpan berkasnya seperti rahasia.
//     Data tabel batas_laju (pembatas laju sementara) tidak ikut dicadangkan.
// ─────────────────────────────────────────────

const BACKUP_VERSI    = 1;
const BACKUP_LEWATI   = ["batas_laju"];   // skema ikut, isi tidak
const RESTORE_CHUNK   = 50;               // baris per batch INSERT
const NAMA_AMAN       = /^[A-Za-z_][A-Za-z0-9_]*$/;
const qi = (n) => `"${String(n).replace(/"/g, '""')}"`;

const bytesKeB64 = (u8) => { let s = ""; for (let i = 0; i < u8.length; i += 0x8000) s += String.fromCharCode(...u8.subarray(i, i + 0x8000)); return btoa(s); };
const b64KeBytes = (b) => Uint8Array.from(atob(b), c => c.charCodeAt(0));
// D1 mengembalikan BLOB sebagai array angka → simpan sebagai {"$blob": base64}
const kodeNilai  = (v) => Array.isArray(v) ? { $blob: bytesKeB64(new Uint8Array(v)) } : v;
const bacaNilai  = (v) => (v && typeof v === "object" && "$blob" in v) ? b64KeBytes(v.$blob) : v;

async function buatBackup(env) {
  const { results: objek } = await env.DB.prepare(
    `SELECT type, name, tbl_name, sql FROM sqlite_master
      WHERE sql IS NOT NULL AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '_cf_%'
      ORDER BY rowid`
  ).all();
  const tabel = objek.filter(o => o.type === "table");
  const lain  = objek.filter(o => o.type !== "table");

  const data = {};
  for (const t of tabel) {
    const rows = [];
    if (!BACKUP_LEWATI.includes(t.name)) {
      for (let off = 0, hal = 1000; ; off += hal) {
        let res;
        try { res = await env.DB.prepare(`SELECT * FROM ${qi(t.name)} ORDER BY rowid LIMIT ${hal} OFFSET ${off}`).all(); }
        catch { res = await env.DB.prepare(`SELECT * FROM ${qi(t.name)} LIMIT ${hal} OFFSET ${off}`).all(); } // tabel WITHOUT ROWID
        for (const r of res.results) {
          const o = {};
          for (const [k, v] of Object.entries(r)) o[k] = kodeNilai(v);
          rows.push(o);
        }
        if (res.results.length < hal) break;
      }
    }
    data[t.name] = rows;
  }

  let urutan = [];
  try { urutan = (await env.DB.prepare("SELECT name, seq FROM sqlite_sequence").all()).results; } catch { /* tanpa AUTOINCREMENT */ }

  return {
    versi: BACKUP_VERSI,
    dibuat: new Date().toISOString(),
    database: "ocw",
    skema: {
      tabel: tabel.map(t => ({ nama: t.name, sql: t.sql })),
      lain:  lain.map(o => ({ jenis: o.type, nama: o.name, sql: o.sql })),
    },
    urutan,
    data,
  };
}

// Urutkan tabel supaya tabel yang dirujuk (REFERENCES) dibuat dan diisi lebih dulu
function urutTabel(tabel) {
  const nama = new Set(tabel.map(t => t.nama));
  const peta = new Map(tabel.map(t => [t.nama, t]));
  const hasil = [], status = new Map();
  const kunjung = (n) => {
    if (status.get(n)) return;
    status.set(n, 1);
    for (const m of peta.get(n).sql.matchAll(/REFERENCES\s+["`\[]?([A-Za-z_][A-Za-z0-9_]*)/gi)) {
      if (m[1] !== n && nama.has(m[1])) kunjung(m[1]);
    }
    hasil.push(peta.get(n));
  };
  tabel.forEach(t => kunjung(t.nama));
  return hasil;
}

// Validasi menyeluruh SEBELUM ada yang dihapus, supaya berkas rusak tidak mengosongkan database
function periksaBackup(b) {
  if (!b || b.versi !== BACKUP_VERSI || !b.skema || !Array.isArray(b.skema.tabel) || !Array.isArray(b.skema.lain) || !b.data || typeof b.data !== "object")
    return "Format backup tidak valid";
  if (!b.skema.tabel.length) return "Backup tidak berisi tabel";
  const nama = new Set();
  for (const t of b.skema.tabel) {
    if (!t || !NAMA_AMAN.test(t.nama || "") || /^(sqlite_|_cf_)/i.test(t.nama)) return `Nama tabel tidak valid: ${t && t.nama}`;
    if (!/^\s*CREATE\s+TABLE\s/i.test(t.sql || "") || String(t.sql).includes(";\n")) return `SQL tabel tidak valid: ${t.nama}`;
    nama.add(t.nama);
  }
  for (const o of b.skema.lain) {
    if (!o || !NAMA_AMAN.test(o.nama || "") || !/^\s*CREATE\s+(UNIQUE\s+INDEX|INDEX|VIEW|TRIGGER)\s/i.test(o.sql || "")) return `Objek skema tidak valid: ${o && o.nama}`;
  }
  for (const [tb, rows] of Object.entries(b.data)) {
    if (!nama.has(tb)) return `Data untuk tabel yang tidak ada di skema: ${tb}`;
    if (!Array.isArray(rows)) return `Data tabel ${tb} harus berupa daftar baris`;
    for (const r of rows) {
      if (!r || typeof r !== "object") return `Baris tidak valid di tabel ${tb}`;
      for (const k of Object.keys(r)) if (!NAMA_AMAN.test(k)) return `Nama kolom tidak valid di tabel ${tb}: ${k}`;
    }
  }
  return null;
}

async function pulihkan(env, b) {
  const d1 = env.DB;
  const defer = () => d1.prepare("PRAGMA defer_foreign_keys = true");
  const tabel = urutTabel(b.skema.tabel);

  // 1. hapus semua objek lama (view, trigger, tabel; index ikut terhapus bersama tabel)
  const { results: lama } = await d1.prepare(
    `SELECT type, name FROM sqlite_master
      WHERE type IN ('view','trigger','table') AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '_cf_%'`
  ).all();
  const urutHapus = { view: 0, trigger: 1, table: 2 };
  const hapus = lama.sort((a, c) => urutHapus[a.type] - urutHapus[c.type])
    .map(o => d1.prepare(`DROP ${o.type.toUpperCase()} IF EXISTS ${qi(o.name)}`));
  if (hapus.length) await d1.batch([defer(), ...hapus]);

  // 2. buat tabel
  await d1.batch([defer(), ...tabel.map(t => d1.prepare(t.sql))]);

  // 3. isi data
  let baris = 0;
  for (const t of tabel) {
    const rows = (b.data[t.nama] || []).filter(r => Object.keys(r).length);
    for (let i = 0; i < rows.length; i += RESTORE_CHUNK) {
      const stmts = rows.slice(i, i + RESTORE_CHUNK).map(r => {
        const k = Object.keys(r);
        return d1.prepare(`INSERT INTO ${qi(t.nama)} (${k.map(qi).join(",")}) VALUES (${k.map(() => "?").join(",")})`)
          .bind(...k.map(c => bacaNilai(r[c])));
      });
      await d1.batch([defer(), ...stmts]);
      baris += stmts.length;
    }
  }

  // 4. index, view, trigger
  const urutLain = { INDEX: 0, "UNIQUE INDEX": 0, VIEW: 1, TRIGGER: 2 };
  const lain = [...b.skema.lain].sort((a, c) => (urutLain[String(a.jenis).toUpperCase()] ?? 9) - (urutLain[String(c.jenis).toUpperCase()] ?? 9));
  if (lain.length) await d1.batch(lain.map(o => d1.prepare(o.sql)));

  // 5. pulihkan penghitung AUTOINCREMENT (agar id baru tidak memakai ulang id lama); tidak fatal bila ditolak
  for (const s of Array.isArray(b.urutan) ? b.urutan : []) {
    if (!s || !NAMA_AMAN.test(s.name || "") || !Number.isFinite(Number(s.seq))) continue;
    try {
      await d1.batch([
        d1.prepare("DELETE FROM sqlite_sequence WHERE name = ?").bind(s.name),
        d1.prepare("INSERT INTO sqlite_sequence (name, seq) VALUES (?, ?)").bind(s.name, Number(s.seq)),
      ]);
    } catch { /* abaikan */ }
  }
  return { tabel: tabel.length, baris };
}

async function handleBackup(request, env, aksi) {
  const user = await authenticate(request, env.JWT_SECRET);
  if (!user) return noAuth();
  if (user.role !== "admin") return err("Forbidden", 403);

  if (aksi === "backup") {
    if (request.method !== "GET") return err("Method not allowed", 405);
    const b = await buatBackup(env);
    const res = new Response(JSON.stringify(b), {
      headers: {
        "Content-Type": "application/json; charset=utf-8",
        "Content-Disposition": `attachment; filename="backup-ocw-${b.dibuat.slice(0, 19).replace(/[:T]/g, "-")}.json"`,
        "Cache-Control": "no-store",
      },
    });
    return res;
  }

  // restore
  if (request.method !== "POST") return err("Method not allowed", 405);
  if (new URL(request.url).searchParams.get("konfirmasi") !== "ya")
    return err("Restore menimpa seluruh database. Tambahkan ?konfirmasi=ya untuk melanjutkan.", 400);
  const body = await request.json().catch(() => null);
  const bad = periksaBackup(body);
  if (bad) return err(bad, 400);
  const hasil = await pulihkan(env, body);
  return ok(hasil);
}

// ─────────────────────────────────────────────
// 8. ROUTER UTAMA
// ─────────────────────────────────────────────

function parseRoute(pathname) {
  // /auth/login          → { type: "auth" }
  // /products            → { type: "crud", table: "products", id: null }
  // /products/42         → { type: "crud", table: "products", id: "42" }
  const parts = pathname.replace(/^\//, "").split("/");
  if (parts[0] === "auth") return { type: "auth" };
  if (parts[0] === "verifikasi") return { type: "verifikasi", arg: parts.slice(1).join("/") };
  if (parts[0] === "profil")     return { type: "profil",     arg: parts.slice(1).join("/") };
  if (parts[0] === "saya")       return { type: "saya",       arg: parts[1] || "" };
  if (parts[0] === "backup" || parts[0] === "restore") return { type: "backup", arg: parts[0] };
  if (parts[0]) return { type: "crud", table: parts[0], id: parts[1] || null };
  return { type: "unknown" };
}

// ─────────────────────────────────────────────
// 9. CORS HELPER (opsional, aktifkan jika perlu)
// ─────────────────────────────────────────────

function withCors(response) {
  const res = new Response(response.body, response);
  res.headers.set("Access-Control-Allow-Origin", "*");
  res.headers.set("Access-Control-Allow-Methods", "GET,POST,PUT,DELETE,OPTIONS");
  res.headers.set("Access-Control-Allow-Headers", "Content-Type, Authorization");
  res.headers.set("Access-Control-Expose-Headers", "Content-Disposition");
  return res;
}

// ─────────────────────────────────────────────
// 10. ENTRY POINT
// ─────────────────────────────────────────────

export default {
  async fetch(request, env) {
    // Preflight CORS
    if (request.method === "OPTIONS")
      return new Response(null, {
        status: 204,
        headers: {
          "Access-Control-Allow-Origin":  "*",
          "Access-Control-Allow-Methods": "GET,POST,PUT,DELETE,OPTIONS",
          "Access-Control-Allow-Headers": "Content-Type, Authorization",
        },
      });

    if (!env.JWT_SECRET)
      return withCors(err("JWT_SECRET belum diatur (wrangler secret put JWT_SECRET)", 500));

    const url   = new URL(request.url);
    const route = parseRoute(url.pathname);

    let response;
    try {
      if (route.type === "auth")
        response = await handleAuth(request, env);
      else if (route.type === "verifikasi")
        response = await handleVerifikasi(request, env, route.arg);
      else if (route.type === "profil")
        response = await handleProfil(request, env, route.arg);
      else if (route.type === "saya")
        response = await handleSaya(request, env, route.arg);
      else if (route.type === "backup")
        response = await handleBackup(request, env, route.arg);
      else if (route.type === "crud")
        response = await handleCrud(request, env, route.table, route.id);
      else
        response = notFound("Endpoint tidak ditemukan");
    } catch (e) {
      console.error(e);
      response = SQL_ERR.test(String(e && e.message))
        ? err("Data melanggar aturan database: " + e.message, 409)
        : err("Internal server error", 500);
    }

    return withCors(response);
  },
};
