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

# Paket kirim wajib diperiksa statusnya dulu; jangan tutup sebelum cek
close_files=$(grep -rl 'CLOSE_IPC_PROTOCOL' src --include='*.h' --include='*.c' --include='*.inc' || true)
if [ -n "$close_files" ]; then
    hits=$(awk '
        /CLOSE_IPC_PROTOCOL/ { close_line = FNR; close_file = FILENAME }
        {
            if (close_line && FILENAME == close_file && FNR == close_line + 1 && ($0 ~ /if \(sent\.status/ || $0 ~ /if \(send_result\.status/)) {
                printf "%s:%d: %s\n", FILENAME, FNR, $0
            }
        }
    ' $close_files)
    if [ -n "$hits" ]; then
        printf '%s\n' "$hits" >&2
        report "CLOSE_IPC_PROTOCOL sebelum status kirim diperiksa"
    fi
fi

# } else { selalu menempel; else tidak boleh turun baris sendiri
else_files=$(grep -rlE '^[ \t]*else \{' src --include='*.h' --include='*.c' --include='*.inc' || true)
if [ -n "$else_files" ]; then
    hits=$(awk '
        {
            if (FNR == 1) {
                prev = ""
            }
            if ($0 ~ /^[ \t]*else \{/ && prev ~ /\}[ \t]*$/) {
                printf "%s:%d: %s\n", FILENAME, FNR, $0
            }
            prev = $0
        }
    ' $else_files)
    if [ -n "$hits" ]; then
        printf '%s\n' "$hits" >&2
        report "else turun baris sendiri: tulis } else { menempel"
    fi
fi

# { di baris sendiri hanya boleh setelah syarat if multi-baris
brace_files=$(grep -rlE '^[ \t]*\{$' src --include='*.h' --include='*.c' --include='*.inc' || true)
if [ -n "$brace_files" ]; then
    hits=$(awk '
        {
            if (FNR == 1) {
                prev = ""
            }
            if ($0 ~ /^[ \t]*\{[ \t]*$/ && prev ~ /^[ \t]*if \(.*\)[ \t]*$/) {
                printf "%s:%d: %s\n", FILENAME, FNR, $0
            }
            prev = $0
        }
    ' $brace_files)
    if [ -n "$hits" ]; then
        printf '%s\n' "$hits" >&2
        report "{ di baris sendiri setelah syarat satu baris: tempelkan ke if"
    fi
fi

# Penamaan bukaan handler: pemanggil ipc_deserialize memakai deserialized_ircvdi
hits=""
for f in $(grep -rl 'ipc_deserialize(' src --include='*.h' --include='*.c' --include='*.inc' || true); do
    case "$f" in
        src/include/ipc/deserialize.h) continue ;;
    esac
    if ! grep -q 'deserialized_ircvdi' "$f"; then
        hits="$hits
$f"
    fi
    if ! grep -q 'received_protocol' "$f"; then
        hits="$hits
$f: tanpa received_protocol"
    fi
    if ! grep -q 'ipc_deserialize BERHASIL' "$f"; then
        hits="$hits
$f: tanpa LOG_DEBUG ipc_deserialize BERHASIL di cabang else"
    fi
done
hits=$(printf '%s' "$hits" | sed '/^$/d')
if [ -n "$hits" ]; then
    printf '%s\n' "$hits" >&2
    report "pemanggil ipc_deserialize tanpa deserialized_ircvdi/received_protocol/LOG_DEBUG BERHASIL di else"
fi

# Log handler dan sender selalu label-first ("%s...")
hits=$(grep -rnE 'LOG_(ERROR|INFO|WARN|DEBUG)\("' src/master/ipc src/include/workers src/workers/ipc src/workers/orilink \
        --include='*.h' --include='*.c' --include='*.inc' | grep -v 'LOG_[A-Z]*("%s' || true)
if [ -n "$hits" ]; then
    printf '%s\n' "$hits" >&2
    report "log handler/sender tanpa label di awal: pakai \"%s...\""
fi

# Badan prepare mengikuti ipc_prepare_cmd_worker_worker_info() (deserialize.h
# tidak berisi definisi prepare sehingga tidak ikut diperiksa di sini)
prepare_files=$(grep -rl 'static inline ipc_protocol_t_status_t ipc_prepare_cmd_' src/include/ipc --include='*.h' || true)
if [ -n "$prepare_files" ]; then
    hits=$(grep -nE 'result = \{ \.status|ipc_protocol_t \*p = oritlsf_calloc|sizeof\(\*payload\)|Failed to allocate IPC_|\*payload = \*' $prepare_files || true)
    if [ -n "$hits" ]; then
        printf '%s\n' "$hits" >&2
        report "badan prepare menyimpang: ikuti ipc_prepare_cmd_worker_worker_info() (cast + sizeof tipe, log nama tipe + strerror(errno), payload per field)"
    fi
fi

# Sender dan relay memakai cmd_result/send_result tanpa nama cmd/queued/sent
sender_files="src/include/workers/master_ipc_cmds.h src/include/master/worker_ipc_cmds.h src/include/master/worker_ipc_relay.h"
hits=$(grep -nE 'ipc_protocol_t_status_t cmd =|status_t queued|ssize_t_status_t sent|return cmd\.status|return queued|return sent\.status' $sender_files src/master/ipc/*.c || true)
if [ -n "$hits" ]; then
    printf '%s\n' "$hits" >&2
    report "sender/relay menyimpang: pakai cmd_result/send_result, tangani gagal di cabangnya"
fi

# LOG_DEBUG Sent wajib menjadi pernyataan pertama di cabang else hasil kirim
hits=$(awk '
    {
        if (FNR == 1) {
            prev = ""
        }
        if ($0 ~ /LOG_DEBUG\("%sSent / && prev !~ /\} else \{/) {
            printf "%s:%d: %s\n", FILENAME, FNR, $0
        }
        if ($0 ~ /[^ \t]/) {
            prev = $0
        }
    }
' $sender_files src/master/ipc/*.c)
if [ -n "$hits" ]; then
    printf '%s\n' "$hits" >&2
    report "LOG_DEBUG Sent di luar cabang else: pindahkan ke else setelah cek send_result"
fi

# Guard *wot ulangan dilarang: tipe worker adalah identitas proses sendiri
hits=$(grep -rnE '\*(worker_ctx|ctx)->wot !=' src --include='*.h' --include='*.c' --include='*.inc' || true)
if [ -n "$hits" ]; then
    printf '%s\n' "$hits" >&2
    report "guard *wot diulang: tipe worker dijamin proses sendiri, hapus cek *wot"
fi

# Field session adalah parameter pemanggil; literal 0xff dilarang di badan
# sender, relay, dan prepare (sentinel 0xff terlihat di titik panggil)
hits=$(grep -n '0xff' $sender_files $prepare_files || true)
if [ -n "$hits" ]; then
    printf '%s\n' "$hits" >&2
    report "0xff hardcode di sender/relay/prepare: teruskan session_index sebagai parameter dari pemanggil"
fi

# Alokasi payload di deserialize.h mengikuti gaya yang sama seperti prepare:
# cast + sizeof(tipe) dan log nama tipe + strerror(errno)
hits=$(grep -nE 'sizeof\(\*payload\)|Failed to allocate IPC_' src/include/ipc/deserialize.h || true)
if [ -n "$hits" ]; then
    printf '%s\n' "$hits" >&2
    report "alokasi deserialize.h menyimpang: pakai cast + sizeof(tipe) dan log nama tipe + strerror(errno)"
fi

if [ "$fail" -ne 0 ]; then
    exit 1
fi
printf 'style: bersih\n'
