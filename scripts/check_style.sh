#!/bin/sh
# Periksa gaya penulisan kode yang wajib mengikuti acuan pemilik
# (handle_master_ipc_hello1() di src/master/ipc/hello1.c).
# Dijalankan oleh git hook dan CI. Keluar bukan-nol bila ada pelanggaran.
set -u

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT" || exit 1

fail=0

report() {
    printf 'style: %s\n' "$1" >&2
    fail=1
}

# Jaga keluar satu baris ditulis dalam blok agar titik return terlihat
hits=$(grep -rnE '^[[:space:]]*if \(.*\) return [^;]+;$' src \
        --include='*.h' --include='*.c' --include='*.inc' || true)
if [ -n "$hits" ]; then
    printf '%s\n' "$hits" >&2
    report "guard satu baris: tulis dalam blok, bukan if (...) return ...;"
fi

# Identasi awal baris memakai tab, bukan spasi (poly1305 adalah kode pihak ketiga)
hits=$(grep -rnP '^\t' src --include='*.h' --include='*.c' --include='*.inc' \
        | grep -v 'poly1305-donna' || true)
if [ -n "$hits" ]; then
    printf '%s\n' "$hits" >&2
    report "indentasi tab di awal baris: gunakan spasi"
fi

# Buffer mentah wajib ditutup di cabang gagalnya, bukan sebelum status diperiksa
files=$(grep -rl 'ipc_deserialize(' src --include='*.h' --include='*.c' --include='*.inc' || true)
if [ -n "$files" ]; then
    hits=$(awk '
        /CLOSE_IPC_RAW_PROTOCOL/ { close_line = FNR; close_file = FILENAME }
        {
            if (close_line && FILENAME == close_file && FNR == close_line + 1 && $0 ~ /if \(deserialized/) {
                printf "%s:%d: %s\n", FILENAME, FNR, $0
            }
        }
    ' $files)
    if [ -n "$hits" ]; then
        printf '%s\n' "$hits" >&2
        report "CLOSE_IPC_RAW_PROTOCOL sebelum status deserialisasi diperiksa"
    fi

    # Payload sudah dijamin ipc_deserialize; jangan ulangi cek !update sesudahnya
    hits=$(awk '
        /ipc_deserialize\(/ { window = 8 }
        {
            if (window > 0) {
                window--
                if ($0 ~ /!update/) {
                    printf "%s:%d: %s\n", FILENAME, FNR, $0
                }
            }
        }
    ' $files)
    if [ -n "$hits" ]; then
        printf '%s\n' "$hits" >&2
        report "cek !update diulang setelah ipc_deserialize"
    fi
fi

if [ "$fail" -ne 0 ]; then
    exit 1
fi
printf 'style: bersih\n'
