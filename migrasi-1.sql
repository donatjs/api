-- migrasi-1.sql — token verifikasi sertifikat, profil publik peserta, pembatas laju.
-- Jalankan SEKALI setelah skema.sql (ALTER TABLE gagal bila diulang):
--   wrangler d1 execute ocw --remote --file=./migrasi-1.sql
ALTER TABLE sertifikat ADD COLUMN token TEXT NOT NULL DEFAULT '';
UPDATE sertifikat SET token = lower(hex(randomblob(12))) WHERE token = '';
CREATE UNIQUE INDEX IF NOT EXISTS idx_sertifikat_token ON sertifikat(token) WHERE token <> '';

ALTER TABLE peserta ADD COLUMN slug TEXT NOT NULL DEFAULT '';
ALTER TABLE peserta ADD COLUMN publik TEXT NOT NULL DEFAULT 'Tidak' CHECK (publik IN ('Tidak', 'Ya'));
CREATE UNIQUE INDEX IF NOT EXISTS idx_peserta_slug ON peserta(slug) WHERE slug <> '';

CREATE TABLE IF NOT EXISTS batas_laju (
  kunci TEXT PRIMARY KEY,
  jendela INTEGER NOT NULL,
  n INTEGER NOT NULL
);
