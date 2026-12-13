# xcoin-wallet

A minimal, auditable **post-quantum** command-line wallet for xCoin (XID).

## Features

- **Post-quantum only.** Every Xcoin address is a witness v3 script tree over
  **post-quantum keys only**: an **ML-DSA-65** (FIPS 204) leaf plus an
  **SLH-DSA-SHA2-128s** (FIPS 205, hash-based) fallback leaf from the same key
  position. Addresses look like `xpa1r…` (`txa1r…` on testnet A). There is no
  non-quantum spend path — coins move only with a real post-quantum signature
  (through the ML-DSA-65 leaf). See "Addresses" below.
- **Deterministic, self-custody.** One 256-bit seed is your entire wallet: it
  always regenerates the same keys and addresses, so the seed alone is a
  complete backup — and anyone who has it controls the coins.
- **Offline signing — the seed never touches the node.** Derivation and signing
  happen inside this binary, built from the node's own PQClean sources (vendored
  in `pqcrypto/` and compiled in by `xcoin-wallet-ffi`), so they are the
  identical code paths the node validates. The node's former
  `pqderiveaddress` / `pqsignrawtransaction` RPCs (removed 2026-09-14) are
  replaced by this CLI.
- **Proven on-chain.** Since 2026-09-24 the full witness v3 payment path works:
  `address` derives the live chains' form and `send` signs the v3 tagged sighash
  offline.
- **No node needed.** With no local node configured, balances and fees come
  from the public explorer (`https://superknet.com`) API, transactions are built
  and signed on your machine, and the explorer relays the one signed
  transaction. Creating a key and receiving coins work with no node at all.
- **Forum identity.** Every key also has an `xid1…` handle — the identity the
  MineDifferent forum verifies.
- **Hardware-key option.** Bind the wallet to an NTAG 424 DNA card so the seed
  is sealed in the chip and never displayed. See "Hardware-key wallets" below.
- **Encrypted `.mmm` wallet files** — scrypt-derived SHAKE-256 encryption with an
  HMAC-SHA256 tamper tag; optional passphrase, legacy plaintext migration.
- **Full wallet CLI** — balance/UTXOs with maturity status, coin selection,
  fee estimation, `--dry-run`, `--json` everywhere.
- **Exact-decimal amounts end-to-end** — no floating point ever touches a value
  that gets signed.

## Quick Start

### Latest releases

- **Latest CLI:** [github.com/showtimemaker/xcoin-wallet-cli](https://github.com/showtimemaker/xcoin-wallet-cli)
- **Desktop app:** [github.com/showtimemaker/xcoin-wallet-desktop](https://github.com/showtimemaker/xcoin-wallet-desktop)

### Download from release

Grab the binary for your platform from
[github.com/SystemThreat/xcoin-wallet/releases](https://github.com/SystemThreat/xcoin-wallet/releases)
— `linux-x64`, `linux-arm64`, `macos-x64`, `macos-arm64`, `windows-x64`,
`windows-arm64` — check it against `SHA256SUMS.txt`, and put
`xcoin-wallet-cli` somewhere on your `PATH`:

```bash
# macOS (Apple Silicon) example, for tag v0.1.1:
curl -LO https://github.com/SystemThreat/xcoin-wallet/releases/download/v0.1.1/xcoin-wallet-cli-v0.1.1-macos-arm64.tar.gz
curl -LO https://github.com/SystemThreat/xcoin-wallet/releases/download/v0.1.1/SHA256SUMS.txt
shasum -a 256 -c SHA256SUMS.txt          # Linux: sha256sum -c SHA256SUMS.txt
tar xzf xcoin-wallet-cli-v0.1.1-macos-arm64.tar.gz
sudo install -m 755 xcoin-wallet-cli /usr/local/bin/
```

Building from source instead requires a Rust toolchain:
`cargo build --release --package xcoin-wallet-cli` (binary in `target/release/`).

### Create your wallet

`create` is fully offline (it never touches the network) and prints your seed
and first address. **It writes no wallet file — the seed is the only copy**, so
write it down before doing anything else:

```
# 1. Ideally on a machine that is offline (Wi-Fi off).
xcoin-wallet-cli create                  # alias: new — prints the seed + your xpa1r… address

# 2. WRITE THE 64-hex SEED DOWN on paper/metal. Lose it and the coins are gone.

# 3. Now write the encrypted wallet file (~/.xcoin/wallet.mmm) from the seed:
xcoin-wallet-cli restore                 # hidden prompt: paste the seed, choose a passphrase

# 4. Show your receiving address (safe to share):
xcoin-wallet-cli address
```

### Check balance & send

No node needed: when no local node is configured, the CLI uses the public
explorer (`https://superknet.com`) for balances, fees, and broadcast.

```
xcoin-wallet-cli balance                 # spendable vs immature coins
xcoin-wallet-cli utxos                   # per-UTXO maturity countdown
xcoin-wallet-cli send <dest> <amount>    # signs offline, asks you to confirm
xcoin-wallet-cli send <dest> <amount> --dry-run   # sign + policy-check, broadcast nothing
```

Mainnet is the default network; add `--testnet` for testnet A (`txa1r…`
addresses). To run against your own node instead, see "Running your own node"
below.

## Commands

Global options (accepted by every command): `--file <wallet>`, `--config <nex.conf>`,
`--rpc-host / --rpc-port / --rpc-user / --rpc-password`, `--explorer <url>`,
`--hrp xpa|txa`, `--network mainnet|testnet` (or `--mainnet` / `--testnet`),
`--passphrase-fd N` (current passphrase), `--new-passphrase-fd N` (new passphrase for
`encrypt`), `--json`.

Defaults: the wallet is `~/.xcoin/wallet.mmm` (falling back to the first `*.mmm`
in `~/.xcoin`, then to a legacy `~/.xcoin/wallet.seed`); the network is
**mainnet**; and when no local node is configured (no `~/.xcoin/nex.conf`,
`--config`, or `--rpc-*`), balances, fees, and broadcasts go through the public
explorer `https://superknet.com` (override with `--explorer` or
`XCOIN_EXPLORER`).

### Wallet commands

| Command | What it does |
|---|---|
| `create` (alias `new`) | Generate a new seed: prints the seed and your first address. **Writes no wallet file** — the seed it prints is the only copy. `--no-reveal` is refused (nothing is written to hide); `--offline` is accepted but deprecated (create never touches the network). |
| `restore` (alias `import`) | Write the encrypted wallet file from a seed: hidden prompt by default, or `--from-file PATH`, or a positional `SEED` (warns — a seed on the command line can land in shell history and `ps`). Offers a new passphrase (empty = none, confirmed by repeating). Refuses to overwrite an existing wallet; never prints the restored seed. |
| `address` / `receive` / `show [--index N]` | Show the receiving (two-leaf) address of the key at `--index` (default 0). `--identity` shows the forum identity (`xid1…`) instead, `--carried` the single-leaf form. `--json` includes all three forms. |
| `addresses [--start N] [--count N] [--identity] [--carried]` | List derived addresses, one per line (default: indices 0–4). |
| `balance` / `status [--index N]` | Split **spendable** vs **immature** (coinbase younger than 1,000 confirmations), with total, UTXO counts, and scan height. Explorer backends also show **`Pending in`/`Pending out`** — mempool payments not yet confirmed, and confirmed coins a pending transaction is spending. |
| `utxos [--index N]` | Every UTXO with amount, kind, height, confirmations, and spendable flag. |
| `send <dest> <amount>` | Select coins, estimate the fee, sign offline, confirm, broadcast. See "Sending" below. |
| `info` | Chain name and height (`--json` adds mempool size). |
| `seed` | Verification only: confirms a wallet exists at the default path. The seed is **intentionally never displayed**. |
| `backup <dest>` | Copy the wallet file somewhere safe (mode 0600); refuses to overwrite; a directory destination gets a timestamped `xcoin-wallet-backup-<epoch>.mmm` name. |
| `encrypt` | Encrypt a wallet file in place with a passphrase (rewrites it in the encrypted MMM1 format). Refuses card-bound wallets. |
| `wallets` | List wallet files found in `~/.xcoin` and `~/.dex-wallet`, with their format and card binding; the wallet this invocation uses (`--file` or the default search) is included and marked `<- active wallet`. |
| `reset --backup <path> --yes` | Retire the wallet — copies it to the backup path, then removes the original. Refuses card-bound wallets and existing backup paths. |

### Card-wallet commands

Card commands need a PC/SC reader (e.g. ACR1252). Each works both as a
top-level `card-<verb>` command and as `card <verb>`:

| Command | What it does |
|---|---|
| `card-detect [--timeout S]` | Wait for a reader and card (default 60 s) and report detection. |
| `card-init [--resettable] [--label L] [--offline]` | Create a **one-file card wallet**: generates a seed and a random card factor, provisions the tapped card, and writes the encrypted MMM5 file. A passphrase is required; the seed is **never displayed**. By default the card is sealed (permanent, non-resettable); `--resettable` keeps the rollback keys so `card-reset` can blank it later. |
| `card-unlock [--timeout S]` | Tap the card and enter the passphrase to unlock a card wallet; prints the primary address without disclosing the seed. |
| `card-info` / `card-test` | Read-only: authenticate the card on the reader and show its UID and family. |
| `card-status` | Whether the current wallet file is card-bound, its format, and whether backups are supported (one-file MMM5 only). |
| `card-list` | List provisioned cards known to this machine (`~/.xcoin/card-<uid>.auth`). |
| `card-backup [--resettable] [--label L] [--timeout S]` | Provision a duplicate backup card for a one-file MMM5 card wallet. There is no paper backup for card wallets — do this and store the cards apart. |
| `card-reset --yes [--timeout S]` | Factory-reset a **resettable** card and retire its key file (moved to `card-<uid>.auth.removed`, never deleted). Sealed cards are refused. |

### Addresses: two-leaf standard, carried form still yours

The receiving address of key index `i` is the protocol-standard **two-leaf**
witness v3 tree over post-quantum keys only:

| Leaf | Version | Script |
|---|---|---|
| ML-DSA-65 (FIPS 204) — the only spend path | `0xc0` | `<SHA-256(ML-DSA pubkey)> OP_CHECKSIG` |
| SLH-DSA-SHA2-128s (FIPS 205, hash-based fallback) | `0xc2` | `<SLH-DSA pubkey (32 B)> OP_CHECKSIG` |

Both keys come from the same seed position, so the same seed and index always
produce the same address. Earlier builds of this wallet printed the **single-leaf**
tree of the same key; that form is still derived, still scanned by
`balance`/`utxos`, and still called **carried** — nothing needs to be moved.

```bash
xcoin-wallet-cli address                  # xpa1r…  (two-leaf: ML-DSA + SLH-DSA)
xcoin-wallet-cli address --carried        # xpa1r…  (single-leaf form of the same key)
xcoin-wallet-cli --json address           # both, plus the scriptPubKeys
```

### Forum identity (`xid1…`)

Every key also has a **forum identity**: the same 32 bytes the addresses commit
to (SHA-256 of the ML-DSA-65 public key) as a bech32m string under the prefix
`xid`. It is not an address — no node reads it as one and nothing can be paid
to it; it is the handle you post under on MineDifferent.

```bash
xcoin-wallet-cli address --index 101 --identity   # xid1…
xcoin-wallet-cli addresses --count 3 --identity   # index  xpa1r…  xid1…
```

### The `.mmm` wallet file

Wallet files are branded binary formats only this CLI reads (`XCOINMMM1`
passphrase-encrypted, `XCOINMMM5` one-file card, plus legacy `XCOINMMM2` and
plaintext `wallet.seed`). The seed is encrypted with a scrypt-derived key and an
HMAC integrity tag: any tampering or wrong passphrase is detected before the
seed is used.

Honesty about guarantees: a file extension can't stop other software from
*opening* a file — encryption is what does. **With a passphrase**, the file is
real encryption: useless without the passphrase. **Without one**, it is still
opaque and tamper-evident, but anyone holding the file plus this open-source
tool could decode it. Card-bound wallets add the physical card as a second
factor and never display the seed at all.

- Passphrases are entered at a hidden prompt (or `--passphrase-fd N` for
  automation). `XCOIN_WALLET_PASSPHRASE` is **deliberately refused** — the CLI
  exits immediately if it is set.
- The default `--file` prefers `~/.xcoin/wallet.mmm`, then the first other
  `*.mmm`, then a legacy `~/.xcoin/wallet.seed`.

### Sending

`send <dest> <amount>` (or `--to ADDRESS --amount XID`) selects coins, builds,
signs, confirms, and broadcasts:

- Coinbase outputs younger than **1,000 confirmations are immature** and are
  excluded from coin selection automatically; `balance`/`utxos` show how long
  is left.
- Amounts below the 10,000-satoshi consensus output floor are refused; change
  below the floor is folded into the fee instead of creating dust.
- Fees: auto-estimated via `estimatesmartfee` (6 blocks), or `--feerate`
  (XID/kvB), or an absolute `--fee`. `--max-fee` (default 0.1 XID) refuses
  runaway fees.
- Before broadcasting, `send` asks you to **type `SEND`** (blank cancels);
  `--yes` skips the prompt, and `--json` requires `--yes` or `--confirm`.
  `--confirm <destination>` is a checked programmatic confirmation: the value
  must equal the destination address exactly, so a script can't blindly sign
  the wrong recipient. A non-interactive run (script, pipe) with no confirmation
  at all is **refused** — it never broadcasts unconfirmed; `--dry-run` previews
  are unaffected.
- `--dry-run` signs and previews without broadcasting anything.
- Every signing path is offline in this binary — the seed never leaves the
  machine and never reaches the node (see "Security notes").

```bash
xcoin-wallet-cli send xpa1r… 1.0                    # prompts: type SEND
xcoin-wallet-cli send xpa1r… 1.0 --dry-run          # sign + preview, broadcast nothing
xcoin-wallet-cli send --to xpa1r… --amount 0.5 --yes --json
xcoin-wallet-cli send --to xpa1r… --amount 0.5 --confirm xpa1r… --json   # checked confirmation
```

### Testnet examples

```bash
alias xw='xcoin-wallet-cli --testnet'

xw info                          # chain height
xw balance                       # spendable vs immature
xw utxos                         # per-UTXO maturity status
xw send "$(xw address)" 1.0 --dry-run    # sign + preview, broadcast nothing
```

Testnet A addresses start with `txa1r…`; mainnet (the default) with `xpa1r…`.

## Running your own node

The wallet is a full-node client (like `bitcoin-cli` needs `bitcoind`). Point
your miner or your wallet at a node **you** run.

> The full node is public: [github.com/SystemThreat/xCoin](https://github.com/SystemThreat/xCoin)
> — build `nexd` from it (see its INSTALL.md). Everything else in this README —
> keys, identity, forum sign-in — works with no node at all.

### Config (`~/.xcoin/nex.conf`)

Keep RPC bound to localhost. Never expose it to the internet without the
hardening below.

```ini
# mainnet example
server=1
listen=1
rpcbind=127.0.0.1
rpcallowip=127.0.0.1
rpcuser=CHOOSE_A_USER
rpcpassword=CHOOSE_A_LONG_RANDOM_PASSWORD
# txindex=1        # only if you want full `history` across the chain
```

Start the node (`nexd`), let it sync, then the wallet talks to it over
localhost.

### Is it safe to run your own node? (honest answer)

**Running your own node for your own wallet, on your own machine, is the safest
setup** — you validate your own transactions, and offline signing means your
seed never leaves your machine even if the node is remote or compromised. Do
this.

**What is NOT safe is exposing your node's RPC to the public internet**
casually. RPC can control the node. If you ever front a node for others (a
shared/public RPC):

- Bind RPC to `127.0.0.1` only and reach it through a proxy/tunnel — never bind
  to `0.0.0.0`.
- Use a long random `rpcpassword` and **`-rpcwhitelist`** to allow only the
  methods the wallet needs — scantxoutset, createrawtransaction,
  decoderawtransaction, estimatesmartfee, getblockchaininfo, getblockcount,
  getblockhash, getblock, getmempoolinfo, getnetworkinfo, getrawmempool,
  getrawtransaction, sendrawtransaction, testmempoolaccept — nothing that can
  stop or reconfigure the node.
- Put rate-limiting / a WAF in front (`scantxoutset` is heavy and will be
  abused).
- Understand the privacy trade-off: users of your RPC reveal their addresses to
  your node. Their *seed* stays safe (offline signing); their *privacy* does
  not.

**Caveat:** this is pre-release software on a young network. Treat mainnet
balances as experimental until the network is publicly established (public
peers + seed nodes).

### Getting real coins into a wallet

A fresh wallet is empty. To hold spendable cash:

1. Point a miner at the wallet's address (`xcoin-wallet-cli address`), or receive a
   payment to it.
2. Mined coinbase becomes spendable after **1,000 confirmations** (`balance`
   shows the countdown).
3. Then `send` it — offline-signed, and for card wallets, gated by a card tap.

That is the full loop: receive → mature (1,000 confs) → spend = P2P electronic
cash.

## Hardware-key wallets (NTAG 424 DNA)

The strictest mode: bind the wallet to a physical **NTAG 424 DNA** RFID card so
the seed is sealed to the chip and **never displayed — from creation through every
use**. This needs a PC/SC reader (e.g. ACR1252); everything else is built in —
no extra packages.

```bash
# Create a one-file card wallet (tap a blank card when prompted):
xcoin-wallet-cli card-init --file ~/.xcoin/wallet001.mmm

# From then on, every command that opens the wallet asks for a
# passphrase AND a card tap:
xcoin-wallet-cli balance                      # tap to unlock, then scan
xcoin-wallet-cli send <dest> 1.0              # tap to sign

# Make a duplicate backup card (there is no paper backup — do this):
xcoin-wallet-cli card-backup --file ~/.xcoin/wallet001.mmm

xcoin-wallet-cli card-test                    # verify a card without touching a wallet
xcoin-wallet-cli card-unlock                  # tap + passphrase, show the address
xcoin-wallet-cli card-list                    # cards provisioned on this machine
```

**How it works — genuine two-factor decryption.** A random 32-byte *card factor*
is written into the chip's proprietary file, which the chip releases only after
AES **EV2 authentication** over an encrypted, MAC'd channel (NXP AN12196; the
AES-CBC/CMAC card protocol is implemented in `xcoin-wallet-core` against NIST
vectors). The machine keeps the card's per-card AES keys and the encrypted wallet
file (`XCOINMMM5` one-file format: the card records live inside the `.mmm` under
your passphrase). The wallet key is `scrypt(card_factor + passphrase)`.

**Permanent by default (non-resettable).** Provisioning changes the card's keys
to random values, and by default the card is then **sealed**: the master and
write keys are discarded everywhere, leaving only the read key needed to unlock.
A sealed card can never be reset to factory, never have its factor rewritten — so
nobody can accidentally wipe or reuse it. This is irreversible; pass
`--resettable` at creation to keep the rollback keys instead (then `card-reset`
can return the card to blank and retires its key file to
`card-<uid>.auth.removed`).

- **Disk alone is useless** — the wallet file has no key material without the
  card; without the card it cannot be decrypted.
- **Card alone is useless** — the factor is meaningless without the passphrase;
  add one for a third factor.
- **The seed is never revealed** — `card-init` does not print it, and `seed`,
  `encrypt`, and `reset` all refuse on a card wallet.

**Honest limits — read these:**

- **No paper backup, and permanent cards can't be recycled.** If you lose every
  card for a wallet, the coins are gone — and a sealed card can never be reset,
  so a lost card is also lost hardware. *Always* make at least one
  `card-backup` and store the cards apart.
- **A file extension cannot enforce access — encryption does.** `.mmm` is opaque
  and tamper-evident, but it's the card (and the passphrase) that make it
  unopenable by anything else, including this CLI.
- **The seed never reaches the node.** Signing happens in this binary, offline;
  the node (or explorer) is only asked to scan and to broadcast the finished
  transaction.
- **Memory safety is best effort.** Secrets are wrapped in zeroizing buffers,
  but a general-purpose language can't guarantee zero copies — honestly labeled.

## Seed hygiene: history, scrollback

Two different places a seed can leak, and what this wallet does about each:

**Terminal scrollback** — `create` prints the seed to your terminal, and
anything printed stays in the scrollback even after `clear`. Copy it to paper or
metal, then clear the screen yourself (Terminal.app / iTerm2: `Cmd+K`; or run
`clear` and close the scrollback). The seed is safe once the wallet file exists
via `restore`.

**Shell history** — anything *typed as an argument* lands in `~/.zsh_history`
and is visible in `ps` while running. Avoid it entirely:

- `restore` with no argument uses a **hidden prompt** (nothing echoed, nothing
  saved) — the default;
- `restore --from-file /Volumes/USB/backup.seed` reads a file — best for
  air-gap moves;
- a positional `restore <seed>` works but prints a warning.

If you must type a secret into the shell: `setopt HIST_IGNORE_SPACE` in
`~/.zshrc`, then prefix the command with a space and zsh never records it. To
purge after the fact, delete the line from `~/.zsh_history` and start a new
shell.

## Mining with your address

Point any Xcoin miner (e.g. the MMM Mac Metal Miner) at the pool using your address as
the stratum username. Append `.aName` to name your rig on the leaderboard:

```
xpa1r<youraddress>.studio-m3pro
```

Pool: `pool.macmetalminer.com:3333`. Mined coinbase outputs mature after **1,000
confirmations** — `balance`/`utxos` show the countdown.

## Environment variables

None are required for interactive use — you'll be prompted for anything secret,
and nothing persists. They exist only to run the wallet headless/scripted.

| Variable | Kind | When / why |
|---|---|---|
| `XCOIN_RPC_PASSWORD` | **secret** | Node RPC password, used only if not passed via `--rpc-password` or found in `nex.conf`. Keeps the RPC password off the command line (where `ps` would show it). This is the *node's* password, not your seed. |
| `XCOIN_EXPLORER` | config | Explorer base URL; same as `--explorer`, and an explicit flag always wins. With neither set and no local node configured, the public explorer is the default backend. |
| `XCOIN_HRP` | config | Address HRP (`xpa` or `txa`); same as `--hrp`, which also selects the network. |
| `XCOIN_COLOR` | config | `1` forces color on for pipes and logs; `NO_COLOR` and `TERM=dumb` disable it. |
| `HOME` | config | Locates `~/.xcoin/`. Standard; set by your shell. |

**Your seed, card factor, and wallet passphrase are NEVER read from an environment
variable** — anywhere. `XCOIN_WALLET_PASSPHRASE` is **deliberately refused**: if it
is set, the affected command fails immediately, because an environment variable is
readable by every process you run and tends to land in shell history. The only
secret that may live in env is the node's RPC password — the node's secret, not
yours.

**Automation** uses a file descriptor instead: the top-level `--passphrase-fd N`
option reads the passphrase from fd `N`, so it never appears in the command line,
the environment, `ps`, or history:

```bash
xcoin-wallet-cli --passphrase-fd 3 balance 3</path/to/passphrase-file   # fd, mode 0600
printf '%s\n' "$pass" | xcoin-wallet-cli --passphrase-fd 0 send …      # or stdin
```

For normal interactive use, set nothing — just answer the prompts.

## Tests

```bash
cargo test --workspace    # unit tests: derivation, transactions, storage formats,
                          # card crypto (AES-CMAC NIST vectors), fees, amounts
```

Everything runs offline — no hardware, no node, no network. The card protocol is
validated against published NXP/NIST vectors; before trusting a real card on your
reader, run `card-test` with a factory card.

## Security notes

- **The seed is everything.** Generate it with `create` (which never touches the
  network), back it up on paper/metal, never share it, never type it into a
  website or app.
- The wallet file is an encrypted `.mmm` format (see above), written atomically
  at mode `0600` inside `~/.xcoin` (mode `0700`), and `reset` copies the wallet
  to a backup path before removing the original.
- The CLI talks only to **your own node** over localhost RPC — or to the public
  explorer you name — and only for chain data and broadcast. Derivation and
  signing happen in this binary, from the node's own PQClean sources; the seed
  **never reaches the node** — or anything else.
- Amounts are handled as exact decimals end-to-end; no floating point ever
  touches a value that gets signed.
- Deterministic keys: the same seed always restores the same wallet — the tests
  pin the derivation and address vectors byte-for-byte against the node's own
  derivation (SHAKE256 HD path → ML-DSA-65 keygen, SLH-DSA-SHA2-128s fallback,
  two-leaf and carried trees).

## License

MIT — see LICENSE.
