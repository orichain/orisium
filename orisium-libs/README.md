# orisium-libs

Pustaka infrastruktur Orisium: allocator TLSF (`oritlsf/`), timer wheel
(`oritw/`), async poll/event (`async/`), dan estimator Kalman
(`kalman/`), beserta header dasarnya sendiri (`types.h` untuk `status_t`,
`log.h`, `constants.h`) dan dua subheader utilitas yang dipakainya
(`utilities/timing.h`, `utilities/numeric.h`).

Folder ini disiapkan di dalam repo Orisium untuk kemudian dipush ke repo
`orisium-libs` tersendiri, lalu dipakai Orisium sebagai submodule seperti
`orisign`. Langkah pemakaian setelah repo pustaka dibuat:

1. Push isi folder ini ke repo `orisium-libs` baru.
2. Di repo Orisium: `git submodule add <url-orisium-libs> orisium-libs`.
3. Hapus folder `oritlsf/`, `oritw/`, `async/`, `kalman/` lama dari
   `src/include/` dan arahkan include path Makefile ke `orilib/include`.
4. Hapus salinan folder ini dari repo Orisium.

Implementasi log hanya mencakup cabang `DEVELOPMENT` (ke layar atau file)
dan `PRODUCTION` (file). Thread pembersih log lama, yang bergantung pada
state aplikasi, tetap tinggal di aplikasi.
