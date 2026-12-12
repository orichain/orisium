# Aturan model AI — Orisium

Ikuti juga kontrak teknis dan aturan pemeriksaan di [AGENTS.md](AGENTS.md).
Gunakan root Orisium sebagai Location OpenCode.

1. Baca dan periksa dulu. Permintaan baca, penjelasan, atau saran hanya memberi
   izin baca. Untuk tugas perubahan, semua hasil agen masuk ke `draft/` terlebih
   dahulu; semua file asli di luar folder itu terkunci.
2. Buat tepat satu unified diff untuk setiap file yang terdampak:
   `draft/<nama-tugas>/<jalur-asli>.patch`. Jangan menulis salinan file lain,
   laporan terpisah, hasil build, atau data runtime. Jaga pekerjaan lokal pemilik.
3. Pada setiap header hunk `@@ ... @@`, tulis `Alasan:` tepat di blok yang
   diusulkan: sebutkan apa yang berubah, kenapa diperlukan, dan dampaknya.
   Jangan menyisipkan alasan sebagai baris yang ikut masuk ke file asli.
4. Tunggu persetujuan eksplisit pemilik atas patch tertentu. Hanya pemilik yang
   menerapkan patch yang disetujui setelah `git apply --check` lulus. Agen
   tidak membuka pengunci. Persetujuan patch tidak mencakup stage, commit,
   atau push.
5. Sebutkan path patch dan file tujuannya, serta pemeriksaan yang benar-benar
   dilakukan. Jaga semua draf di luar build dan alur produksi.
