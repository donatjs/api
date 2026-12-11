-- migrasi-2.sql : katalog kursus, belajar, ujian online, sertifikat otomatis
-- Jalankan sekali:  wrangler d1 execute ocw --remote --file=migrasi-2.sql
-- Aman dijalankan ulang (IF NOT EXISTS / pengecekan duplikat).

-- Isi materi per modul. Dipisah dari tabel modul supaya materi Draft tidak ikut terbaca lewat CRUD mahasiswa.
CREATE TABLE IF NOT EXISTS materi (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  modul_id INTEGER NOT NULL UNIQUE REFERENCES modul(id) ON DELETE CASCADE,
  isi TEXT NOT NULL DEFAULT ''
);

-- Modul yang sudah ditandai selesai oleh peserta (hanya ditulis Worker).
CREATE TABLE IF NOT EXISTS progres (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  peserta_id INTEGER NOT NULL REFERENCES peserta(id) ON DELETE CASCADE,
  modul_id INTEGER NOT NULL REFERENCES modul(id) ON DELETE CASCADE,
  tgl TEXT NOT NULL DEFAULT '',
  UNIQUE (peserta_id, modul_id)
);

-- Satu baris per percobaan ujian: waktu mulai (detik epoch), waktu selesai, dan urutan soal yang diacak untuk peserta itu.
CREATE TABLE IF NOT EXISTS percobaan (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ujian_id INTEGER NOT NULL REFERENCES ujian(id) ON DELETE CASCADE,
  peserta_id INTEGER NOT NULL REFERENCES peserta(id) ON DELETE CASCADE,
  mulai INTEGER NOT NULL,
  selesai INTEGER DEFAULT NULL,
  soal TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX IF NOT EXISTS idx_progres_peserta_id ON progres(peserta_id);
CREATE INDEX IF NOT EXISTS idx_percobaan_peserta_ujian ON percobaan(peserta_id, ujian_id);

-- ─────────────── Bank soal ───────────────
-- UTS-01 sudah punya 2 soal (id 1-2); ditambah 8 sehingga total 10. UAS-01: 10 soal.
-- Kunci jawaban tidak pernah dikirim ke peserta; penilaian di Worker.
WITH v(kode, p, a, b, c, d, k) AS (VALUES
 ('UTS-01', 'Apa yang dihasilkan oleh ekspresi new Mahasiswa("Budi") di JavaScript?',
   'Salinan dari kelas Mahasiswa', 'Sebuah fungsi biasa', 'Sebuah objek baru (instance) dari kelas Mahasiswa', 'Sebuah modul baru', 'C'),
 ('UTS-01', 'Apa fungsi constructor dalam sebuah kelas?',
   'Menghapus objek dari memori', 'Mengubah kelas menjadi fungsi', 'Mengunci semua properti objek', 'Menginisialisasi objek yang baru dibuat', 'D'),
 ('UTS-01', 'Manakah pernyataan yang benar tentang hubungan kelas dan objek?',
   'Objek adalah cetak biru, kelas adalah hasilnya', 'Kelas adalah cetak biru, objek adalah instance dari kelas', 'Kelas dan objek adalah hal yang sama', 'Objek hanya bisa dibuat tanpa kelas', 'B'),
 ('UTS-01', 'Kata kunci apa yang dipakai untuk membuat kelas turunan dari kelas lain di JavaScript?',
   'extends', 'implements', 'inherits', 'super', 'A'),
 ('UTS-01', 'Apa yang dimaksud method overriding?',
   'Dua method bernama sama dengan parameter berbeda dalam satu kelas', 'Menghapus method milik kelas induk', 'Kelas anak mendefinisikan ulang method yang sudah ada di kelas induk', 'Memanggil method tanpa membuat objek', 'C'),
 ('UTS-01', 'Apa yang dimaksud polimorfisme?',
   'Satu kelas hanya boleh memiliki satu objek', 'Menyembunyikan atribut dari luar kelas', 'Mengubah tipe data secara otomatis', 'Objek berbeda merespons pemanggilan method yang sama dengan perilakunya masing-masing', 'D'),
 ('UTS-01', 'Bagaimana mendeklarasikan field private pada kelas JavaScript modern?',
   'Diawali kata kunci hidden', 'Diawali tanda #, misalnya #saldo', 'Diawali garis bawah, lalu JavaScript otomatis menjadikannya privat', 'Ditulis dengan huruf kapital semua', 'B'),
 ('UTS-01', 'Apa inti dari abstraksi dalam PBO?',
   'Memodelkan hanya atribut dan perilaku yang relevan dengan masalah yang diselesaikan', 'Membuat banyak objek sekaligus', 'Menyalin semua method dari kelas induk', 'Mengganti nama variabel agar lebih pendek', 'A'),

 ('UAS-01', 'Apa arti kata kunci static pada sebuah method kelas?',
   'Method hanya bisa dipanggil satu kali', 'Method dipanggil langsung pada kelas, bukan pada instance', 'Method tidak boleh memakai parameter', 'Method otomatis menjadi private', 'B'),
 ('UAS-01', 'Apa manfaat utama getter dan setter?',
   'Membuat program berjalan lebih cepat', 'Menghindari penggunaan constructor', 'Mengendalikan akses dan validasi saat properti dibaca atau diubah', 'Membuat kelas tidak bisa diwariskan', 'C'),
 ('UAS-01', 'Manakah perbedaan komposisi dan pewarisan yang benar?',
   'Komposisi memodelkan hubungan "memiliki" (has-a), pewarisan memodelkan hubungan "adalah" (is-a)', 'Komposisi hanya untuk fungsi, pewarisan hanya untuk variabel', 'Keduanya selalu menghasilkan struktur yang sama', 'Pewarisan memodelkan "memiliki", komposisi memodelkan "adalah"', 'A'),
 ('UAS-01', 'Apa yang diperiksa oleh operator instanceof?',
   'Apakah dua objek memiliki nilai yang persis sama', 'Apakah sebuah variabel sudah dideklarasikan', 'Apakah sebuah method bersifat static', 'Apakah sebuah objek dibuat dari kelas tertentu atau turunannya', 'D'),
 ('UAS-01', 'JavaScript tidak memiliki kata kunci abstract. Cara yang umum untuk mencegah kelas abstrak dibuat langsung adalah...',
   'Menambahkan tanda # pada nama kelas', 'Melempar error di constructor bila new.target sama dengan kelas itu sendiri', 'Menghapus constructor dari kelas', 'Menjadikan semua method static', 'B'),
 ('UAS-01', 'Prinsip Single Responsibility berarti...',
   'Setiap kelas sebaiknya hanya punya satu alasan untuk berubah', 'Setiap program hanya boleh punya satu kelas', 'Setiap kelas hanya boleh punya satu method', 'Setiap objek hanya boleh dipakai satu kali', 'A'),
 ('UAS-01', 'Apa keluaran kode berikut? class Hewan { suara() { return "..."; } } class Kucing extends Hewan { suara() { return "meong"; } } const h = new Kucing(); console.log(h.suara());',
   '...', 'undefined', 'meong', 'Terjadi error', 'C'),
 ('UAS-01', 'Apa yang dilakukan super.suara() di dalam method kelas anak?',
   'Membuat method suara baru di kelas induk', 'Menghapus method suara milik kelas anak', 'Mengubah method suara menjadi static', 'Memanggil method suara milik kelas induk', 'D'),
 ('UAS-01', 'Mengapa polimorfisme memudahkan pemeliharaan kode?',
   'Karena kode tidak perlu memakai kelas sama sekali', 'Karena method yang sama dapat dipanggil pada berbagai tipe objek tanpa percabangan if untuk setiap tipe', 'Karena semua objek otomatis menjadi satu tipe', 'Karena tidak perlu lagi memberi nama method', 'B'),
 ('UAS-01', 'Apa yang terjadi bila kode di luar kelas mengakses field private #saldo?',
   'SyntaxError: field private tidak dapat diakses dari luar kelas', 'Mengembalikan undefined', 'Mengembalikan nilai saldo seperti biasa', 'Mengembalikan null', 'A')
)
INSERT INTO soal (ujian_id, nama, pertanyaan, opsi_a, opsi_b, opsi_c, opsi_d, kunci)
SELECT u.id, v.p, v.p, v.a, v.b, v.c, v.d, v.k
  FROM v JOIN ujian u ON u.kode = v.kode
 WHERE NOT EXISTS (SELECT 1 FROM soal s WHERE s.ujian_id = u.id AND s.pertanyaan = v.p);

-- ─────────────── Materi belajar (contoh) ───────────────
-- Format: ## judul, - daftar, ``` kode ```, `kode`, **tebal**. Bisa diedit dosen/admin dari halaman modul di katalog.html.
INSERT OR IGNORE INTO materi (modul_id, isi)
SELECT id, '## Tujuan pembelajaran
- Menjelaskan apa itu pemrograman berorientasi objek (PBO) dan mengapa dipakai di industri.
- Membedakan kelas dan objek.
- Menyiapkan proyek payung `pbo-lab` untuk latihan sepanjang semester.

## Mengapa PBO?
Program yang besar sulit dipelihara bila semua kode tersebar sebagai fungsi dan variabel lepas. PBO mengelompokkan **data** dan **perilaku** yang saling berkaitan ke dalam satu unit, sehingga kode lebih mudah dibaca, diuji, dan dikembangkan oleh banyak orang.

## Kelas dan objek
**Kelas** adalah cetak biru. **Objek** adalah hasil nyata (instance) yang dibuat dari cetak biru itu.

```js
class Mahasiswa {
  constructor(nim, nama) {
    this.nim = nim;
    this.nama = nama;
  }
  perkenalan() {
    return `Halo, saya ${this.nama} (${this.nim})`;
  }
}

const budi = new Mahasiswa("2026001", "Budi");
console.log(budi.perkenalan());
```

## Empat pilar PBO
- **Enkapsulasi**: menyembunyikan detail internal objek.
- **Abstraksi**: memodelkan hanya hal yang relevan.
- **Pewarisan**: kelas anak mengambil sifat kelas induk.
- **Polimorfisme**: method yang sama, perilaku berbeda tergantung objeknya.

## Latihan
- Buat kelas `Buku` dengan properti `judul` dan `penulis`, serta method `info()`.
- Buat dua objek dari kelas tersebut lalu tampilkan hasil `info()` keduanya.' FROM modul WHERE kode = 'M01';

INSERT OR IGNORE INTO materi (modul_id, isi)
SELECT id, '## Tujuan pembelajaran
- Membuat kelas turunan dengan `extends`.
- Menimpa method induk (overriding) dan memanggil versi induk dengan `super`.
- Menjelaskan polimorfisme dengan contoh nyata.

## Pewarisan
Kelas anak mewarisi atribut dan method kelas induk, lalu menambah atau mengubahnya.

```js
class Hewan {
  constructor(nama) { this.nama = nama; }
  suara() { return "..."; }
}

class Kucing extends Hewan {
  suara() { return "meong"; }
}

class Anjing extends Hewan {
  constructor(nama) {
    super(nama);        // wajib dipanggil sebelum memakai this
    this.jenis = "anjing";
  }
  suara() { return "guk"; }
}
```

## Method overriding dan super
Kelas anak boleh mendefinisikan ulang method induk. Untuk tetap memakai perilaku induk, panggil `super.namaMethod()`.

## Polimorfisme
Kode yang sama bisa bekerja pada berbagai jenis objek:

```js
const daftar = [new Kucing("Tom"), new Anjing("Rex")];
for (const h of daftar) {
  console.log(h.nama + ": " + h.suara());
}
```
Tidak ada `if` untuk memeriksa tipe; setiap objek tahu cara menjawab `suara()` sendiri.

## Latihan
- Tambahkan kelas `Burung` yang mewarisi `Hewan`.
- Buat method `perkenalan()` di `Hewan` yang memanggil `this.suara()`, lalu amati hasilnya pada tiap anak kelas.' FROM modul WHERE kode = 'M05';
