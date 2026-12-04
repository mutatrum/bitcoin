# Native Stratum Local Mining Server

[Stratum Local](https://github.com/mutatrum/stratum-local) is a minimal,
open-mode binary mining protocol based on single-segment unpacked Cap'n Proto
messages (`StratumMessage`). It allows downstream miners, proxies, routers, and
pools to receive live block templates directly from Bitcoin Core, construct
their own coinbase payout outputs, and submit shares or solved blocks over a
bidirectional framed stream.

When enabled, the in-node Stratum Local server replaces the standalone
`sl-server` process by speaking the Stratum Local wire protocol directly from
`bitcoind` / `bitcoin-node` without an extra Mining IPC hop.

## Prerequisites

Stratum Local requires [Cap'n Proto](https://capnproto.org/) (serialization
libraries `capnp`, `kj`, and the `capnpc` schema compiler; Cap'n Proto RPC is
not used by Stratum Local). On Debian/Ubuntu:

    $ sudo apt-get install capnproto libcapnp-dev

## Build Options

Two CMake build options control Stratum Local support:

* `-DWITH_STRATUM_LOCAL=ON` (default `ON` on Unix, `OFF` on Windows): compiles
  the Stratum Local server with Unix domain socket (`stratum-local+unix://`)
  support only. Pass `-DWITH_STRATUM_LOCAL=OFF` to disable it completely.
* `-DWITH_STRATUM_LOCAL_TCP=ON` (default `OFF`, requires
  `-DWITH_STRATUM_LOCAL=ON`): additionally enables Direct Framed TCP
  (`stratum-local://`) listeners.

Example (Unix IPC only, default):

    $ cmake -B build -DWITH_STRATUM_LOCAL=ON

Example (Unix IPC + Direct Framed TCP):

    $ cmake -B build -DWITH_STRATUM_LOCAL=ON -DWITH_STRATUM_LOCAL_TCP=ON

Even when compiled in, the server is inactive at runtime unless at least one
`-stratumbind` option is configured.

## Configuration Options

All options may be passed on the command line or placed in `bitcoin.conf`:

| Option | Default | Description |
| --- | --- | --- |
| `-stratumbind=<address>` | *(disabled)* | Bind a Stratum Local listener (repeatable). Valid values are `unix` (`<datadir>/stratum.sock`), `unix:/custom/path`, or `host[:port]` (default port `3332`, only when built with `-DWITH_STRATUM_LOCAL_TCP=ON`). |
| `-stratumidentity=<name>` | `bitcoin-node` | Server identity label advertised in `RegisterResponse.serverIdentity`. |
| `-stratumgraffiti=<text>` | *(empty)* | Optional template graffiti bytes placed in `MiningJob.templateGraffiti` (max 98 bytes). |
| `-stratumpayout=<addr[:spec]>` | *(none)* | Server-managed payout output rule (repeatable). Optional share suffix: `<N>%`, `<N>bps`, or `<N>ppm` (default `100%`). Rules summing to 100% set `unallocatedSats=0`. |
| `-stratummaxreservedweight=<wu>` | `8000` | Ceiling in Weight Units (WU) for dynamic coinbase weight reservation driven by `SubmitShare.coinbaseWeightNeed` (minimum `2000`, maximum `-blockmaxweight`). |
| `-stratumversionmask=<hex>` | `0x1fffffe0` | Allowed block header `nVersion` rolling bits in hex or decimal (default is BIP 323 bits 5..28; BIP 9 top bits 29..31 are forbidden). |
| `-stratumfeethreshold=<sats>` | `50000` | Mempool fee increase in satoshis that triggers an immediate template refresh (`0` disables fee-triggered refreshes). |
| `-stratumtemplateinterval=<sec>` | `25` | Template refresh and watchdog cadence in seconds (valid range `5..60`). Job retention and extranonce quarantine scale to `max(120, 3 * interval)` seconds. |
| `-stratumvalcachesize=<n>` | `1000` | Maximum number of cached consensus pre-validation (`TestBlockValidity`) entries keyed by `(jobId, payout scriptPubKeys)`. |
| `-stratummaxconnections=<n>` | `0` (auto) | Maximum concurrent Stratum Local client connections. `0` auto-caps to `RLIMIT_NOFILE - 128` (clamped to `64..65536`). |
| `-stratumallowunallocated` | `0` | Permit shares that leave part of `unallocatedSats` unclaimed. By default (`0`), shares claiming less than `unallocatedSats` are rejected with `unallocated-funds-prohibited` to prevent accidental reward burns. |

## Usage Examples

### Local Unix Domain Socket (Recommended)

Start `bitcoin-node` listening on `<datadir>/stratum.sock`:

    $ bitcoin-node -stratumbind=unix

Or specify a custom socket path with server-managed solo payout:

    $ bitcoin-node \
      -stratumbind=unix:/run/bitcoin/stratum.sock \
      -stratumidentity=home-node \
      -stratumpayout=bc1q...:100%

The Unix socket is created with permissions `0660` and unlinked on clean
shutdown. Local clients (`sl-router`, `sl-pool`, `sl-sv1-listener`,
`sl-observer`, or custom Stratum Local clients) connect using
`stratum-local+unix:///run/bitcoin/stratum.sock`.

### Direct Framed TCP (Opt-in Build)

When built with `-DWITH_STRATUM_LOCAL_TCP=ON`, TCP listeners can be bound
alongside or instead of Unix sockets:

    $ bitcoin-node -stratumbind=127.0.0.1:3332 -stratumbind=unix

## Security Considerations

* **Unauthenticated protocol:** Stratum Local has no built-in transport
  encryption or client authentication. Prefer `-stratumbind=unix` (protected by
  filesystem permissions) and place a dedicated proxy, router, or TLS reverse
  proxy in front of the node if serving LAN or remote miners.
* **Exposure boundary:** Direct Framed TCP (`-DWITH_STRATUM_LOCAL_TCP=ON`) is
  disabled by default so standard builds cannot accidentally bind a Stratum
  listener to a public network interface.
* **Built-in hardening:** The server enforces fail-closed single-segment frame
  headers (1 MiB ceiling), 10 s handshake and per-frame read deadlines, 2 s
  client send timeouts, bounded job/share/target caches, dynamic sigop reserve
  scaling, and an automatic connection cap below `RLIMIT_NOFILE`.
