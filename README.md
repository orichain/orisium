-----

# Orisium

## Installation

The main development and testing environment currently uses **OpenBSD-7.8**.
The `orisign` submodule is built in CPU mode and requires GMP. Orisium uses
`libcrypto` for AES-CTR.

```bash
git clone https://github.com/orichain/orisium.git
cd orisium
git submodule update --init --recursive
gmake clean debug
```

Installing neovim

```bash
./install-ori-nvim.sh
```

## SQIsign data

New keys and records use the plain `nodekeys/`, `database/`, and `dataab/`
directory names (no `-sqisign` suffix), the same names existing Falcon data
uses. A Falcon identity cannot be reused as an SQIsign identity.

## Jabatan, jobdesk, and timesync

The hardcoded test identities in `src/include/genesis.h` carry a jabatan
(`NOBODY`, `IRJEN`, `PRESIDEN`, or `AB`). After reading its nodekeys, the
first LOGIC worker broadcasts that jabatan to every other worker and
reports it to master, then hands the jabatan jobdesk to the best LOGIC
worker selected by master (`IPC_JABATAN_JOBDESK`, destination index
`0xff`). On an AB node, jobdesk 1 is the timesync job: it samples the five
NTP servers frozen in genesis under Irjen's signature (`pool.ntp.org`,
`time.google.com`, `time.cloudflare.com`, `time.nist.gov`,
`time.windows.com`), requires a quorum of samples agreeing within one
second, and broadcasts the updated `first_start` /
`next_timesync_deadline` schedule to the other LOGIC workers
(`IPC_LOGIC_LOGIC_TIMESYNC`, an info-only relay without avgtt or task
credit in the master). The application measures time; it does not set the
OS clock.

## Source layout

| Area | Entry points and modules |
| --- | --- |
| Master | `src/master.c` and `src/master/`: setup, cleanup, event loop, worker management, IPC, and UDP. |
| Workers | `src/workers/`: worker entry points and IPC dispatch. `src/workers/ipc/` handles master messages and `src/workers/orilink/` handles peer handshakes and retries. |
| Protocols | `src/include/ipc/` and `src/include/orilink/`: message definitions, encoding and decoding, and transport. |
| Runtime | `src/include/async/`, `src/include/oritw/`, `src/include/oritlsf/`, `src/include/kalman/`, and `src/include/utilities/`: events, timers, allocation, estimation, and shared helpers. |

The existing entry headers, such as `ipc.h` and `orilink.h`, include their
modules. Private `.inc` files are included by `src/master.c` or
`src/workers/ipc.c` so code that shares state within a translation unit stays
together.

-----

## Testing

Integration runs use the harness in `integrationtest/muse-run.sh`: `build`
syncs and compiles the copy under `integrationtest/`, `up`/`stop`/`logs`
run node folders there, and `vm-up`/`vm-down`/`vm-status` manage the Rocky
VM test nodes. See `integrationtest/rocky-vms/README.md` for the VM
inventory, peer networking, and how to fetch a VM node's nodekeys for a
local AB test.

## License

This project is licensed under GNU Affero General Public License - see the [LICENSE](https://github.com/orichain/orisium/blob/main/LICENSE) file for details.
