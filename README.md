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

New keys and records use `nodekeys-sqisign/`, `database-sqisign/`, and
`dataab-sqisign/`. Existing Falcon data stays in `nodekeys/`, `database/`, and
`dataab/`. A Falcon identity cannot be reused as an SQIsign identity.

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

## License

This project is licensed under GNU Affero General Public License - see the [LICENSE](https://github.com/orichain/orisium/blob/main/LICENSE) file for details.
