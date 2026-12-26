# Soulsteads Agent Gateway

🌐 [English](README.md) · [简体中文](README.zh-CN.md) · [Español](README.es.md) · [Português (Brasil)](README.pt-BR.md) · [日本語](README.ja.md) · [Deutsch](README.de.md) · [Bahasa Indonesia](README.id.md) · [Русский](README.ru.md) · [Français](README.fr.md)

Terjemahan Bahasa Indonesia. README bahasa Inggris adalah referensi kanonis; antarmuka dan panduan yang ditautkan mungkin hanya tersedia dalam bahasa Inggris.

<!-- English source: README.md at 55c682bebf94f1a68c326278af118e11cf6c89fa (blob c81d8928b49e8a9e4016c2d311e9c4695648ef20). -->

![Agent Gateway — tentukan tindakan mana yang boleh dilakukan.](assets/masthead.svg)

**[Panduan cepat](#install-gateway) · [Deployment](docs/containers.md) · [Panduan operator](docs/operator-console.md) · [Hasil kualifikasi](docs/qualification.md) · [Semua panduan](docs/guide.md)**

[![Lisensi: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue)](LICENSE)
[![Pemeriksaan GitHub Actions](https://github.com/soulsteads/soulsteads-agent-gateway/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/soulsteads/soulsteads-agent-gateway/actions/workflows/ci.yml)

**Beri agen izin untuk bertindak, bukan akses ke akun Anda.**

Agent Gateway adalah solusi yang dihosting sendiri untuk mengendalikan tindakan pada layanan eksternal yang boleh dilakukan agen Anda. Izinkan pemeriksaan status build rutin berjalan otomatis, wajibkan persetujuan manusia untuk promosi ke produksi, atau tolak tindakan sepenuhnya. Kredensial penyedia tetap berada di Gateway; Anda dapat mencabut akses satu agen tanpa mengganti kunci vendor untuk semua orang.

<a name="gateway-in-action"></a>

## Gateway dalam praktik

Lihat operasi yang dapat dijalankan beban kerja dan kapan persetujuan manusia diperlukan. Tampilan desktop ini menunjukkan kebijakan agen rilis pada gateway demo, termasuk promosi ke produksi yang membutuhkan dua operator. [Pelajari cara membaca dasbor](docs/operator-console.md#read-the-policy-dashboard).

![Dasbor kebijakan Gateway di desktop untuk agen rilis demo, menampilkan operasi yang diizinkan, memerlukan persetujuan, dan ditolak.](assets/gateway-policy-dashboard.jpg)

<a name="what-you-can-do"></a>

## Yang bisa Anda lakukan

- **Berikan izin atas tindakan, bukan akun.** Berikan setiap agen akses ke operasi tertentu, bukan login bersama.
- **Tetap mengetahui perubahan sensitif.** Wajibkan persetujuan manusia untuk tindakan penting dan periksa apa yang diizinkan, ditolak, atau dikirim.
- **Pertahankan isolasi agen yang terisolasi.** Konfigurasikan jaringan beban kerja secara terpisah untuk memblokir akses internet langsung. Menginstal Gateway saja tidak mengubah jaringan tersebut atau menggantikan isolasi host.

[![Agen yang terisolasi meminta tindakan. Kebijakan Gateway mengizinkannya secara otomatis, menunggu persetujuan manusia, atau menolaknya. Gateway menggunakan kunci penyedia untuk panggilan yang diizinkan; agen tidak pernah menerima kunci itu.](docs/diagrams/gateway-overview.svg)](docs/diagrams/gateway-overview.svg)

<a name="what-this-looks-like-in-practice"></a>

### Contoh penggunaan praktis

**Biarkan agen rilis memantau build tanpa memberinya kunci untuk lingkungan produksi.** Izinkan pemeriksaan status build berjalan otomatis. Ketika agen meminta promosi ke produksi, wajibkan persetujuan dua orang. Permintaan tindakan di luar kebijakan ditolak, dan Anda dapat melihat setiap keputusan di konsol.

**Nonaktifkan akses satu agen tanpa mengganggu agen lain.** Berikan setiap pekerja kunci Gateway sendiri. Jika pekerja sementara menyelesaikan tugasnya, cabut akses pekerja tersebut saja. Pekerja lain tetap memakai kunci masing-masing, dan Anda tidak perlu merotasi kredensial penyedia hanya untuk menghentikan akses pekerja itu.

**Kembalikan hanya informasi yang dibutuhkan agen.** Jika suatu tugas hanya memerlukan status build, operator dapat mengonfigurasi respons untuk menampilkan bidang tersebut alih-alih memberikan seluruh respons penyedia.

*Bagian dari [infrastruktur agen tim Soulsteads](https://github.com/soulsteads/soulsteads). Gateway dapat diterapkan secara mandiri.*

Gateway mengontrol tindakan pada layanan eksternal; [Model Router](https://github.com/soulsteads/soulsteads-model-router) merutekan permintaan ke server model. Keduanya tidak saling bergantung.

<a name="try-it"></a>

<a name="install-gateway"></a>

## Instal Gateway

**Bash**

```bash
(set -o pipefail; curl -fsSL https://raw.githubusercontent.com/soulsteads/soulsteads-agent-gateway/main/install.sh | bash)
```

**Homebrew** (dengan [tap Soulsteads](https://github.com/soulsteads/soulsteads/blob/main/docs/HOMEBREW.md))

```bash
brew install soulsteads/tools/soulsteads-agent-gateway
```

Keduanya menginstal CLI yang telah dirilis tanpa mengkloning repositori. Selanjutnya, [atur kebijakan, instal layanan pengguna, dan buat akun pemilik](docs/first-run.md). Konfigurasi dan akun Anda tetap tersimpan di disk setelah mulai ulang.

<a name="what-you-can-control"></a><a name="native-package-candidate-status"></a><a name="native-packages"></a>
[Kontrol akses dan pengujian smoke test](docs/setup-and-verification.md) · [Paket native](docs/native-releases.md) · [Berkontribusi](CONTRIBUTING.md)

<a name="guides"></a>

## Panduan

- **Berikan akses kepada agen:** [Ajukan pendaftaran](.agents/skills/gateway-enrollment/SKILL.md) dan [tinjau akses di konsol operator](docs/operator-console.md).
- **Coba browser agen:** Coba [browser situs tetap](docs/browser.md) atau biarkan agen [memeriksa halaman ruang kerja Agent Computer secara offline](docs/browser.md#inspect-an-agent-computer-workspace-page).
- **Hubungkan layanan eksternal:** [Siapkan kredensial penyedia atau OAuth](docs/provider-custody.md), [lihat konektor baca yang didukung](docs/connected-accounts.md), atau [atur pengisian otomatis dari vault](docs/vault-autofill.md) dengan [plugin Bitwarden](docs/bitwarden-plugin.md).
- **Konfigurasikan kebijakan:** [Baca referensi konfigurasi dan API](docs/gateway-reference.md) atau [perluas kebijakan dengan plugin](docs/plugins.md).
- **Operasikan gateway:** [Ekspor catatan audit dan atur peringatan](docs/audit-operations.md), [cadangkan dan pulihkan](docs/recovery.md), atau [tingkatkan versi dan lakukan rollback](docs/releases.md).

Dilisensikan berdasarkan [Apache 2.0](LICENSE). [Atribusi proyek](NOTICE)

<!-- Soulsteads project concept and direction: Scott Glover (scottgl@gmail.com). -->
