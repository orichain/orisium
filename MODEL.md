# Aturan model AI — Orisium

Ikuti juga kontrak teknis dan aturan pemeriksaan di [AGENTS.md](AGENTS.md).
Gunakan root Orisium sebagai Location OpenCode.

1. Baca dan periksa dulu. Permintaan baca, penjelasan, atau saran hanya memberi
   izin baca. Untuk tugas perubahan, semua hasil agen masuk ke `draft/` terlebih
   dahulu, kecuali pekerjaan di `integrationtest/` yang boleh ditulis dan
   dijalankan langsung; file asli di luar kedua folder itu terkunci.
2. Tolak permintaan patch untuk tugas baru jika hasil patch tugas sebelumnya
   belum terverifikasi di branch tujuan pada remote Git. Ikuti cara pemeriksaan
   di [AGENTS.md](AGENTS.md#cara-membuat-draf). Saat menolak, sebutkan patch
   yang tertunda atau kendala verifikasinya. Revisi patch tugas yang sama
   tetap boleh dilakukan.

   Untuk file di luar `integrationtest/`, buat tepat satu unified diff untuk
   setiap file yang terdampak: `draft/<nama-tugas>/<jalur-asli>.patch`.
   Jangan menulis salinan file lain, laporan terpisah, hasil build, atau data
   runtime, kecuali di `integrationtest/` yang boleh berisi salinan build dan
   data uji. Jaga pekerjaan lokal pemilik.
3. Pada setiap header hunk `@@ ... @@`, tulis `Alasan:` tepat di blok yang
   diusulkan: sebutkan apa yang berubah, kenapa diperlukan, dan dampaknya.
   Jangan menyisipkan alasan sebagai baris yang ikut masuk ke file asli.
   Sertakan konteks sebelum dan sesudah perubahan, dan pastikan hitungan baris
   hunk cocok dengan isinya; hitungan salah dilaporkan sebagai `corrupt patch`.
4. Tunggu persetujuan eksplisit pemilik atas patch tertentu; pekerjaan di
   `integrationtest/` tidak memerlukan persetujuan. Hanya pemilik yang
   menerapkan patch yang disetujui setelah `git apply --check` lulus. Agen
   tidak membuka pengunci. Persetujuan patch tidak mencakup stage, commit,
   atau push.
5. Sebutkan path patch, path file tujuan, dan hasil pemeriksaan yang benar-benar
   dilakukan. Tampilkan isi file tujuan versi hasil perbaikan sebelum blok
   perintah cek, apply, commit, dan push yang siap disalin. Beri label
   `Pratinjau hasil patch` jika patch belum diterapkan. Jika pemilik sudah
   menerapkannya, baca ulang file tujuan dan tampilkan isi terkini.
   Sebelum menampilkan blok perintah tersebut, jalankan uji kompilasi pada
   salinan hasil patch di `integrationtest/`. Tampilkan perintah uji, status
   keluar, dan log sesuai [AGENTS.md](AGENTS.md#pemeriksaan-dan-laporan).
   Sertakan `git apply --check -- <path-patch>`, `git apply -- <path-patch>`,
   `git add <file-terkait>`, `git commit -m "<pesan>"`, dan
   `git push origin <branch>`. Kelompokkan commit per tugas dan jangan
   mencampur pekerjaan lokal pemilik. Agen tidak menjalankan stage, commit,
   atau push; pemilik yang menjalankan setelah menyetujui. Jaga semua draf di
   luar build dan alur produksi.

6. `integrationtest/` adalah ruang uji: agen bebas membuat, mengubah,
   mengompilasi, menjalankan, dan menghapus isinya tanpa persetujuan.
   Larangan instalasi paket sistem, stage, commit, dan push tetap berlaku.
