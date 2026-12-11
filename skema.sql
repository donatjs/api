-- skema.sql — Cloudflare D1 untuk OCW-PBO
-- Sumber: ocw.data.js (versi dataset 2026-12-11b), dikonversi otomatis dari helper _T (dataset.js).
-- Terapkan:
--   wrangler d1 execute ocw --remote --file=./skema.sql      (produksi)
--   wrangler d1 execute ocw --local  --file=./skema.sql      (lokal)
-- Aturan konversi: id = INTEGER PRIMARY KEY AUTOINCREMENT (API memakai kolom "id");
--   pengguna: kolom form "sandi" tidak ada di tabel; yang ada sandi_salt dan sandi_hash (diisi API).
--   number -> NUMERIC, date -> TEXT (YYYY-MM-DD), option -> TEXT + CHECK, ref -> INTEGER + FOREIGN KEY.
--   pengguna.peserta_id boleh NULL (admin/dosen) dan sengaja tanpa FOREIGN KEY: form kit mengirim '' untuk ref kosong.
-- Nama tabel sama dengan nama tabel di dataset/config.js (appModul.tb), tanpa awalan.

PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS pengguna (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  nama TEXT NOT NULL DEFAULT '',
  email TEXT NOT NULL DEFAULT '' UNIQUE,
  peran TEXT NOT NULL DEFAULT 'admin' CHECK (peran IN ('admin', 'dosen', 'mahasiswa')),
  peserta_id INTEGER DEFAULT NULL,
  sandi_salt TEXT NOT NULL DEFAULT '',
  sandi_hash TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'Aktif' CHECK (status IN ('Aktif', 'Nonaktif')),
  keterangan TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_pengguna_peserta_id ON pengguna(peserta_id);

CREATE TABLE IF NOT EXISTS bagian (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  kode TEXT NOT NULL DEFAULT '' UNIQUE,
  nama TEXT NOT NULL DEFAULT '',
  urutan NUMERIC NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'Aktif' CHECK (status IN ('Aktif', 'Nonaktif')),
  keterangan TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS modul (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  kode TEXT NOT NULL DEFAULT '' UNIQUE,
  nama TEXT NOT NULL DEFAULT '',
  bagian_id INTEGER NOT NULL REFERENCES bagian(id),
  pertemuan NUMERIC NOT NULL DEFAULT 0,
  durasi NUMERIC NOT NULL DEFAULT 0,
  ringkasan TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'Draft' CHECK (status IN ('Draft', 'Terbit')),
  keterangan TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_modul_bagian_id ON modul(bagian_id);

CREATE TABLE IF NOT EXISTS peserta (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  nim TEXT NOT NULL DEFAULT '' UNIQUE,
  nama TEXT NOT NULL DEFAULT '',
  email TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'Aktif' CHECK (status IN ('Aktif', 'Nonaktif')),
  keterangan TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS ujian (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  kode TEXT NOT NULL DEFAULT '' UNIQUE,
  nama TEXT NOT NULL DEFAULT '',
  jenis TEXT NOT NULL DEFAULT 'UTS' CHECK (jenis IN ('UTS', 'UAS')),
  mulai TEXT NOT NULL DEFAULT '',
  passing NUMERIC NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'Draft' CHECK (status IN ('Draft', 'Dibuka', 'Selesai')),
  keterangan TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS soal (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ujian_id INTEGER NOT NULL REFERENCES ujian(id),
  nama TEXT NOT NULL DEFAULT '',
  pertanyaan TEXT NOT NULL DEFAULT '',
  opsi_a TEXT NOT NULL DEFAULT '',
  opsi_b TEXT NOT NULL DEFAULT '',
  opsi_c TEXT NOT NULL DEFAULT '',
  opsi_d TEXT NOT NULL DEFAULT '',
  kunci TEXT NOT NULL DEFAULT 'A' CHECK (kunci IN ('A', 'B', 'C', 'D')),
  status TEXT NOT NULL DEFAULT 'Aktif' CHECK (status IN ('Aktif', 'Nonaktif')),
  keterangan TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_soal_ujian_id ON soal(ujian_id);

CREATE TABLE IF NOT EXISTS hasil (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ujian_id INTEGER NOT NULL REFERENCES ujian(id),
  nama TEXT NOT NULL DEFAULT '',
  peserta_id INTEGER NOT NULL REFERENCES peserta(id),
  tgl TEXT NOT NULL DEFAULT '',
  nilai NUMERIC NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'Lulus' CHECK (status IN ('Lulus', 'Remedial')),
  keterangan TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_hasil_ujian_id ON hasil(ujian_id);
CREATE INDEX IF NOT EXISTS idx_hasil_peserta_id ON hasil(peserta_id);

CREATE TABLE IF NOT EXISTS sertifikat (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  nomor TEXT NOT NULL DEFAULT '' UNIQUE,
  nama TEXT NOT NULL DEFAULT '',
  peserta_id INTEGER NOT NULL REFERENCES peserta(id),
  ujian_id INTEGER NOT NULL REFERENCES ujian(id),
  nilai NUMERIC NOT NULL DEFAULT 0,
  tgl TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'Terbit' CHECK (status IN ('Terbit', 'Dicabut')),
  keterangan TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_sertifikat_peserta_id ON sertifikat(peserta_id);
CREATE INDEX IF NOT EXISTS idx_sertifikat_ujian_id ON sertifikat(ujian_id);

-- ─────────────────────────────────────────────
-- Data contoh (dari ocw.data.js; pengguna = 3 akun, satu per peran, password sudah di-hash PBKDF2).
-- GANTI password ketiga akun lewat halaman Pengguna setelah login pertama. Hapus bagian ini untuk produksi.
-- ─────────────────────────────────────────────

-- pengguna
INSERT OR IGNORE INTO pengguna (id, nama, email, peran, peserta_id, sandi_salt, sandi_hash, status, keterangan) VALUES (1, 'Administrator', 'admin@example.com', 'admin', NULL, 'f79bcbfc9d3c098beac6f793c211e01c', '8dfaf9fef72882b7f5f1aa6840dc4bcca0f5f4105e21c9d2433037535ba9d32b', 'Aktif', '');
INSERT OR IGNORE INTO pengguna (id, nama, email, peran, peserta_id, sandi_salt, sandi_hash, status, keterangan) VALUES (2, 'Dosen Pengampu', 'dosen@example.com', 'dosen', NULL, 'dccf64770bdd03dee12f730fe35de31d', 'adc36ab249de15d2a939538c74ba4f6c0f755dce4c34a26f7e5a26c4f8f34a6f', 'Aktif', '');
INSERT OR IGNORE INTO pengguna (id, nama, email, peran, peserta_id, sandi_salt, sandi_hash, status, keterangan) VALUES (3, 'Budi Santoso', 'budi@example.com', 'mahasiswa', 1, '83aeb338c68b0deda4a78a635b717599', 'b6de9dccda887fd12729ff40f3b11a409d06d7039251a49556a57b62628f1fb2', 'Aktif', '');

-- bagian
INSERT OR IGNORE INTO bagian (id, kode, nama, urutan, status, keterangan) VALUES (1, 'B1', 'Fondasi OOP', 1, 'Aktif', '');
INSERT OR IGNORE INTO bagian (id, kode, nama, urutan, status, keterangan) VALUES (2, 'B2', 'Pewarisan, Abstraksi, dan UTS', 2, 'Aktif', '');

-- modul
INSERT OR IGNORE INTO modul (id, kode, nama, bagian_id, pertemuan, durasi, ringkasan, status, keterangan) VALUES (1, 'M01', 'Kontrak Kuliah dan Pengantar Pemrograman Berorientasi Objek', 1, 1, 100, 'Kontrak kuliah, RPS 16 pertemuan, alasan OOP menjadi standar industri, dan persiapan proyek payung pbo-lab.', 'Terbit', '');
INSERT OR IGNORE INTO modul (id, kode, nama, bagian_id, pertemuan, durasi, ringkasan, status, keterangan) VALUES (2, 'M05', 'Pewarisan dan Polimorfisme', 2, 5, 100, 'Inheritance, method overriding, super, dan polimorfisme.', 'Draft', '');

-- peserta
INSERT OR IGNORE INTO peserta (id, nim, nama, email, status, keterangan) VALUES (1, '2026001', 'Budi Santoso', 'budi@example.com', 'Aktif', '');
INSERT OR IGNORE INTO peserta (id, nim, nama, email, status, keterangan) VALUES (2, '2026002', 'Ani Wijaya', 'ani@example.com', 'Aktif', '');

-- ujian
INSERT OR IGNORE INTO ujian (id, kode, nama, jenis, mulai, passing, status, keterangan) VALUES (1, 'UTS-01', 'UTS: Evaluasi Tengah Semester', 'UTS', '2026-05-12', 75, 'Dibuka', '');
INSERT OR IGNORE INTO ujian (id, kode, nama, jenis, mulai, passing, status, keterangan) VALUES (2, 'UAS-01', 'UAS: Evaluasi Akhir Semester', 'UAS', '2026-06-20', 75, 'Draft', '');

-- soal
INSERT OR IGNORE INTO soal (id, ujian_id, nama, pertanyaan, opsi_a, opsi_b, opsi_c, opsi_d, kunci, status, keterangan) VALUES (1, 1, 'Apa tujuan enkapsulasi dalam PBO?', 'Apa tujuan enkapsulasi dalam PBO?', 'Menyembunyikan detail internal objek', 'Menggandakan kelas', 'Menghapus atribut', 'Mengubah tipe data', 'A', 'Aktif', '');
INSERT OR IGNORE INTO soal (id, ujian_id, nama, pertanyaan, opsi_a, opsi_b, opsi_c, opsi_d, kunci, status, keterangan) VALUES (2, 1, 'Kata kunci apa yang dipakai kelas anak untuk memanggil konstruktor induk di JavaScript?', 'Kata kunci apa yang dipakai kelas anak untuk memanggil konstruktor induk di JavaScript?', 'this', 'super', 'new', 'extends', 'B', 'Aktif', '');

-- hasil
INSERT OR IGNORE INTO hasil (id, ujian_id, nama, peserta_id, tgl, nilai, status, keterangan) VALUES (1, 1, 'Hasil ujian', 1, '2026-05-12', 80, 'Lulus', '');
INSERT OR IGNORE INTO hasil (id, ujian_id, nama, peserta_id, tgl, nilai, status, keterangan) VALUES (2, 1, 'Hasil ujian', 2, '2026-05-12', 95, 'Lulus', '');

-- sertifikat
INSERT OR IGNORE INTO sertifikat (id, nomor, nama, peserta_id, ujian_id, nilai, tgl, status, keterangan) VALUES (1, 'SLS-2026-001', 'SLS-2026-001', 1, 1, 80, '2026-05-19', 'Terbit', '');
INSERT OR IGNORE INTO sertifikat (id, nomor, nama, peserta_id, ujian_id, nilai, tgl, status, keterangan) VALUES (2, 'SLS-2026-002', 'SLS-2026-002', 2, 1, 95, '2026-05-19', 'Terbit', '');
