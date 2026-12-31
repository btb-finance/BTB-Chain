# Validator node: `btb-node`

`crates/btb-node` is the binary that turns the pieces into a network: it runs one validator, wiring `btb-consensus` (the `Replica`) to `btb-chain` (the `Executor` and `Mempool`) over libp2p/QUIC, and serves a local JSON-RPC API.

Status: a working multi-validator testnet node with persistent storage, evidence-to-slashing and block sync. Also built: an embedded block explorer and a faucet ([TESTNET.md](TESTNET.md)). Not done: a public deployment, state sync from snapshots (see [Limits](#limits)).

For a network where each operator runs a validator on their own machine, see `operator-key`, `assemble-genesis` and `node-config` in [TESTNET.md](TESTNET.md#running-a-public-testnet-plan-not-done).

## Run a local 4-validator testnet

```
cargo build --release -p btb-node            # add --features rocksdb to keep chain state on disk
./target/release/btb-node init-testnet --validators 4 --dir /tmp/btb-net
for i in 0 1 2 3; do ./target/release/btb-node run --config /tmp/btb-net/node$i/node.json & done
curl -s 127.0.0.1:8545/status                # node 0; nodes 1..3 use ports 8546..8548
```

`init-testnet [--chain-id N] [--base-port 9000] [--rpc-base-port 8545] [--oracle true] [--insecure-dealer true]` writes `genesis.json`, `faucet.key` (an account holding everything except the validators' 1,000,000 BTB each) and `nodeN/{validator.key,node.json}`. Validator `i` listens on UDP `base-port + i`. `--oracle true` configures the beacon and two demo feeds, `BTC/USD` (pair 0) and `ETH/USD` (pair 1); the validators **generate the beacon key themselves on chain** in the first `dkg_window` (30) blocks and reshare it in the last 30 blocks of every epoch, with no trusted party and nothing to provision (`random_bytes` traps until the key exists); see [ORACLES.md](ORACLES.md#key-provisioning-and-the-dkg). `--insecure-dealer true` (**testnets only**, implies `--oracle true`) instead deals the first key from this tool, which then sees every share (`nodeN/oracle.share`). Each validator bonds 100,000 BTB; the epoch is 600 blocks. Edit `genesis.json` (`epoch_len`, `min_stake`, `gas_price`, allocations, and for oracles `oracle.rules`: `update_deviation_bps`, `heartbeat_blocks`, `breaker_bps`, `breaker_window`, `breaker_resume_blocks`, `twap_max_window`, see [ORACLES.md](ORACLES.md#update-rule-circuit-breaker-and-twap-built)) before the first start; the validator set and balances are committed in the genesis hash, and the consensus signature domain depends on it.

Without `--features rocksdb` the node keeps chain state in memory and **refuses a `data_dir`** (the consensus safety state would survive a restart while the chain would not). With the feature, `data_dir` holds the chain state (`chain/`, RocksDB), the block history (`blocks/`, RocksDB, see [Block history](#block-history)) and the crash-safety files below, and a restarted node resumes from disk and catches up.

### Config (`node.json`)

| Field | Meaning |
| --- | --- |
| `key_file` | `{"secret": hex}`; the same Ed25519 key signs consensus messages and is the libp2p identity |
| `genesis` | path to `genesis.json` |
| `listen` | `/ip4/127.0.0.1/udp/9000/quic-v1` |
| `peers` | other validators as `/ip4/.../udp/.../quic-v1/p2p/<peer id>`; `btb-node peer-id --key FILE` prints a peer id |
| `rpc` | bind address, loopback only |
| `reporter_key_file` | optional `{"secret": hex}` of the account that signs and pays for `SubmitEvidence` (default: the validator key's own account) |
| `data_dir` | see above |
| `tick_ms` (20), `round_timeout_ms` (2000), `idle_block_ms` (250) | timing; `idle_block_ms` sets how often an idle chain makes an empty block, and so how fast an idle node's disk grows (1000 cuts it about 4x, see [proposal 0003](proposals/0003-storage-growth.md); crons count blocks, so they run less often in wall-clock time while idle) |
| `serve_followers` | optional: serve block sync to non-validators, see [Serving followers](#serving-followers) |
| `sync_poll_ms` | optional: how long a stalled node waits before asking for blocks (default 1000) |
| `oracle_share_file` | optional, **`--insecure-dealer` testnets only**: `{"share": hex}`, this validator's share of the dealt epoch-0 key; chains that generate their key on chain need no such file |
| `dkg_dir` | optional: where finished beacon key shares are stored (`share-<epoch>.json`, mode `0600`); default `<data_dir>/dkg`, else `dkg` next to the config. The file is a cache: a node that lost it re-derives its share from the on-chain DKG board with its consensus key. Environment `BTB_KEY_PASSPHRASE` encrypts the files (ChaCha20-Poly1305, passphrase-derived key; the node then needs the variable at every start). Shares of key generations older than the one in use are deleted |
| `price_interval_ms` | optional: how often a validator observes and signs prices (default 1000) |
| `watch` | optional: the vault's chain watchers for Bitcoin and Solana (`bitcoin`: `esplora` URL or `rpc {url,user,password}`, `network`, `confirmations` (default 6), `fee_rate`, `fee_estimate_blocks`, `scan_blocks`, `poll_ms`, `allow_http`; `solana`: `rpc`, `blockhash_window`, `signature_limit`, `poll_ms`). Each validator should use its own, independent endpoints; without the section it attests nothing. Needs the `https` feature. See [CROSS_CHAIN.md](CROSS_CHAIN.md#chain-watchers) |
| `price_sources` | optional: exchange sources per pair, `[{pair, min_sources, max_age_ms, outlier_bps, sources: [{preset, symbol} or {name, url, pointer, mul, div, max_bytes, timeout_ms}]}]`; fetched in a background thread under `fetch_policy` (https only, public addresses) with the last good value of each source kept; the validator signs the median of its fresh, agreeing sources and reports nothing when too few remain. `pair` is the genesis pair's name or id. Presets (`binance-example`, `coinbase-example`, `bitstamp-example`, `okx-example`) are **examples**, verify before use. Without it (and without the test-only `NodeParams::price_source`) a node reports nothing. See [ORACLES.md](ORACLES.md#sources-on-the-validator-built) |
| `query_pay` | optional: charge for `btb_query` over HTTP, see [Paid queries](#paid-queries). `{free_queries, window_ms, price_per_mgas, min_charge, redeem_min}`, every field optional; defaults from the genesis gas price `g`: 100 free queries per hour, `g * 100,000` per million gas (a tenth of a transaction), `min_charge = g * 1,000`, `redeem_min = g * 10,000,000`. Without it queries are free |
| `price_fetch_interval_ms` | optional: how often every price source is refetched (default 2000, at least 100) |

## Networking

- **Identity.** The libp2p key is the validator Ed25519 key, so the peer id is a function of the consensus key. QUIC's TLS handshake authenticates it; there is no extra handshake. A peer is a validator iff its peer id is derived from a key in the current set; everyone else is disconnected and ignored.
- **Messages.** Each consensus message is one request on a QUIC stream (libp2p request-response, acknowledged with one byte). A frame is `kind:u8 || body`; consensus frames carry the epoch (`u64`) before the message so ended epochs can still serve laggards. Transactions are flooded to all peers on first admission to a mempool.
- **Bounds.** Frames up to 154 MiB (six full 25 MiB payloads plus overhead: a sync response packs blocks up to 25 MiB of payload, always at least one, plus the two blocks proving the commit and up to three epoch-proof blocks; a block request answer stops near five payloads); requests time out after 60 s, length checked before allocation; 512 outstanding requests per peer; a token bucket per peer (default 2000 messages/s, burst 4000; a message costs `1 + bytes/65536`, so a full block is about 400); a peer that sends 20 malformed frames in 10 s is ignored for 30 s. `SyncRequest.from` is rewritten to the authenticated sender so nobody can aim responses at a third party.
- **Oracle frames** (kind 5, at most 2,048 bytes): `Partial{height, holder index, signature}` (accepted only from the peer whose key is that holder of the key of the height's epoch, even if it is not yet in this node's validator set), `Beacon` (a finished beacon, verified before use), `Want{height}` (a node that needs a beacon; also accepted from followers, which may send nothing else but sync requests) `Price` (a validator's signed observation), `Action` (a validator's signed answer to a pending HTTPS action, tag 20; from validators only), `ReportPartial{id, holder index, signature}` (tag 21; accepted only from the peer whose key is that holder), `ReportSig{id, signature}` (a finished report signature, verified before use, tag 22) and `ReportWant{id}` (tag 23). Action and report frames work on chains without an oracle config too (reports then never get a key). See `crates/btb-node/src/oracle.rs`.
- Connections are retried every 500 ms; messages to a disconnected peer are dropped (consensus and sync retransmit).

## How a block is made

1. The driver thread owns the `Replica`, `ChainState`, `Mempool` and `Executor`; network frames, RPC calls and a `tick_ms` timer arrive on one channel, so execution order is commit order.
2. The replica is told not to propose empty blocks by itself (`set_hold_empty_proposals`). The leader proposes immediately when the mempool has transactions, or when an earlier non-empty block still needs the next block's certificate (2-chain commit), and otherwise at most every `idle_block_ms` (crons need blocks). Transactions in the uncommitted ancestors of the block being extended (`Replica::uncommitted_payloads`) are never proposed again, since they can still commit and the copy would fail with `BadNonce` and shadow the real receipt; transactions seen in other unfinished proposals are held back for a while as a hint.
3. The payload is `timestamp:u64 || [tx]` (empty bytes for an empty block), at most 25 MiB (`MAX_PAYLOAD`; `max_block_txs` and `block_gas_limit` still apply, so plain transfers stop at 10,000 per block), optionally followed by the price observations the proposer holds (`[observation]`, at most 1024, each 124 bytes; a block that carries observations is proposed even without transactions). Before voting every replica runs the payload check hook (`set_payload_check`): it decodes, is within the block limits, has no repeated transaction and every transaction passes the stateless checks (chain id, kind, signature, gas limits). A block failing it gets no vote.
4. The chain block is **derived at commit time**: height and parent hash from the chain head, `state_root` from the head state, the proposer's timestamp (not below the parent's). It cannot be fixed at proposal time because with a pipelined 2-chain commit the parent is not executed yet. Every committed consensus block gives exactly one chain block. If the executor rejects a block (it cannot, after the check above) every node falls back to executing it empty, identically.
5. The block is executed (one atomic batch), the mempool is pruned, receipts are indexed. **On a chain with oracles** step 4 waits for the block's beacon: the node queues the committed block, releases its partial signature for that height (never earlier, with the share of that epoch's key) and executes when `t` valid partials, or a verified beacon from a peer, are in (a block of an epoch that has no beacon key yet, the first `dkg_window` blocks when the key is generated on chain, runs at once without one); the beacon is stored with the block history and served to peers that ask. See [CONSENSUS.md](CONSENSUS.md#randomness-beacon-and-execution-lag).

### Execution attestation

Validators vouch for the result of executing the chain, not only for the transactions (design and safety argument: [CONSENSUS.md](CONSENSUS.md#execution-attestation-validators-certify-state-roots)). Every consensus block carries `exec`, a 72-byte claim `height:u64 LE || d:32 || receipts_root:32` (`btb_node::attest::Claim`). `height` is not the proposer's choice: it is the newest block the proposal's ancestry commits (`Replica::exec_height`), and `d` is the node's digest chain at that height:

```
d_0 = SHA256("BTB/exec/genesis/v1" || state_root_0)
d_h = SHA256("BTB/exec/v1" || d_{h-1} || h:u64 LE || state_root_h)     state_root_h = root after executing block h
receipts_root_h = SHA256("BTB/receipts/v1" || n:u64 LE || leaf_1 || .. || leaf_n),
                  leaf = SHA256("BTB/receipt/v1" || id || status || gas || fee || output)
```

- **Proposing.** The driver installs `attest::hooks` on every replica. The provider returns the claim for the requested height from the node's `attest::Window` (the last 1024 executed heights), or `None` while that height is not executed; the replica then keeps the payload queued and the driver calls `Replica::resume` after executing the commits it was handed. In the normal flow the leader of round `r + 1` forms QC(`r`), executes the block it commits and proposes in the same step.
- **Voting.** The check recomputes nothing: it compares the claim with the window entry for that height. Mismatch, wrong height or a malformed claim means no vote (`consensus.exec_rejected` in `btb_status`). An unexecuted height defers the vote until `resume` (`exec_deferred`). A node that restarted without block records for some heights cannot judge claims about exactly those heights (their receipts are unknown) and defers them until the commit point moves on.
- **Executing a committed block** first compares its claim with the window. A committed block was certified by a quorum of validators that each checked it, so a mismatch is either a bug in this node's execution or more than a third of the stake being faulty; the driver stops with `state divergence at block N: ...` and executes nothing further rather than build on a different state. This covers blocks from the node's own consensus instance and from block sync alike.
- **Block records** store the block's `exec` record (digest, receipts root) and `btb_getBlock` returns `exec_digest`, `receipts_root` and `attests_height` (the height the block's own claim is about). The record is written before the executed height is marked done, so a crash between state commit and record write is the only case where a record is missing.
- **Restart.** The window is rebuilt from the block store (receipts roots) and recomputed from the chain state's Merkle roots (digests; a lost or pruned block store costs only the receipts of those heights and a walk over the chain). Nothing attestation-related is added to the safety file.
- **Epochs.** The first block of an epoch attests the previous epoch's last block, so the state after an epoch's last block is certified by the new epoch's validators.
- `NodeParams::test_exec_fault_from` (tests only) makes a node's executor "diverge" from a height on.

### Epochs

The chain fixes the validator set per epoch ([CHAIN.md](CHAIN.md#staking-epochs-and-slashing)). The node runs one `Replica::new_epoch` per epoch, built from `ChainState::epoch_record(epoch)` (set in consensus order, anchor). When the last block of an epoch is executed, the next instance starts; the old one stays as an ended replica (last 8 epochs) that answers sync and catch-up for that epoch's laggards. Messages are routed by their epoch tag.

### Block sync

A laggard normally catches up through the ended consensus instances of its epoch (the last 8 epochs). Block sync removes that bound: a node that has not committed for a second asks a peer (round robin over the validators it knows) for committed blocks **by height**, and it can do that for an arbitrarily old height as long as the peers still have that history (all of it with RocksDB, 4096 heights in memory).

- **Request:** frame kind 3, `from_height:u64` (the node's next unexecuted height). **Response:** kind 4, `epoch:u64`, consecutive consensus blocks of that one epoch (up to 16, plus up to 2 more that act as proof), and a QC for the last block. For the epoch's last block, the stored closing proof (the tail block(s) above the epoch end and the QC that certifies them) is appended. A peer answers an unknown or too-new height with an empty response.
- **Verification** (`sync::verify`), nothing from the peer is trusted: the response must be for the epoch the node is in; the first block must have the node's next height and extend the last block it executed (or the epoch's anchor); every block's payload must match its hash, every block must carry a well-formed execution claim for an earlier height, and every block must link to the previous one by hash, height, round and justify; and block `i` counts as committed only if block `i + 1` has the next round and a quorum certificate for it exists (the justify of block `i + 2`, or the response's QC), which is the 2-chain commit rule. That one QC is verified signature by signature against the epoch's validator set in the epoch's signature domain. The validator set is **derived by the node itself** by executing the chain epoch by epoch (`ChainState::epoch_record`), so epoch records are never taken from a peer. A committed block commits its hash-linked ancestors. Truncated or altered payloads, broken links, QCs of another epoch, forged or short QCs, wrong start and responses with no proof are rejected (and counted in `btb_status` `sync.rejected`). Only the peer asked, once, may answer; others are counted as `unsolicited` and ignored. An answer that arrives after consensus already committed the height asked for is dropped and counted as `overtaken`, not `rejected`: the peer did nothing wrong.
- The verified blocks are executed in order, each after its claim was compared with the node's own digest chain (a certified claim that contradicts the node's execution stops the node, see above), the epoch switches as usual when the last block of an epoch executes (a consensus instance that block sync overtook is dropped), and the node asks again at once. Near the chain's tip a response proves nothing yet (the newest blocks lack their certificate); the node's own consensus instance takes over there.
- `btb_status` `sync`: `requests`, `blocks_synced`, `served`, `rejected`, `unsolicited`, `overtaken`.

A node that is no longer in the allowed set of the peers it asks (removed from the validator set by slashing or low stake, then absent for long) is disconnected by them, unless they serve followers (below).

### Serving followers

A node whose key is not in the validator set ("observing only") follows the chain by block sync alone: it executes every verified block and rebuilds the state. That is what a hosting node does ([HOSTING.md](HOSTING.md); `btb-host` embeds this driver and adds HTTP). Validators serve such followers only if the operator opts in with `"serve_followers"` in `node.json` (`true`, or `{"max_peers": 32, "rate_per_sec": 10, "rate_burst": 20}`; library: `NodeParams::serve_followers`, `net::FollowerPolicy`). Off by default.

- A follower is any peer with an ed25519 identity. Up to `max_peers` stay connected; further ones are disconnected (counted in `net.dropped_follower`).
- A follower may send **block sync requests and nothing else**. Any other frame is dropped and counts as a strike (a peer with 20 strikes in 10 s is banned for 30 s). Followers are never sent consensus traffic, are not in the broadcast set, and cannot submit transactions.
- Each follower has its own token bucket (`rate_per_sec` sustained, `rate_burst` burst; a request costs 1), stricter than the validators' (2,000/s). A sync answer is built from the block store (up to about 25 MiB of payload plus proof blocks), so the limit bounds the work a follower can ask for.
- The answers are verified by the follower itself (`sync::verify`), so serving it needs no trust in either direction. `btb_status` shows `net.followers` and `net.dropped_follower`; `sync.served` counts answers to validators and followers alike.
- `sync_poll_ms` (node.json, library `NodeParams::sync_poll_ms`) shortens the "no commit for 1 s" wait before a node asks for blocks and the 300 ms request gap; hosting nodes set it to 100.

### Crash safety

Two files per node in `data_dir`, each replaced atomically (temp file, fsync, rename):

- `safety-<epoch>.bin`: the consensus `SafetyState`. A failed save aborts the node; a corrupt file refuses to start instead of resetting (a reset could double vote).
- `exec.bin`: last executed consensus block, with a write-ahead entry before each execution (its end is not written: the chain height tells a restarted node whether the block ran).

Consensus waits for these writes, so **the disk's sync time is part of finality**. Each input saves the safety state at most once, before anything it produced is sent. If one write takes 100 ms or more the node prints `slow disk: saving ... took N ms`. A disk so slow that a block's writes add up to more than the round timeout stops the chain from finalizing until it recovers; nothing is lost and no fork is possible.

The replica persists "block h committed" before it emits the `Commit`, so a crash in between would lose h. The safety file therefore records the commit point of what was *executed*, never ahead of the chain; after a restart the replica re-commits (re-fetching blocks by sync) whatever the chain still lacks, and the node skips heights already executed. An interrupted execution is settled from the chain head height.

**Without persistent storage a restarted validator is a brand-new replica with the same key and can equivocate.** Only run in-memory nodes for tests.

With RocksDB the chain state, history and safety files all live under `data_dir`: kill a node (even with `kill -9`) and start it again on the same directory and it resumes, then catches up with block sync or its peers' consensus instances. Restarting **all** validators at once works too (the tail comes back from the block store as described above).

### Block history

Every executed block is stored with its receipts, the consensus block it came from (payload, justify QC) and, for the last block of an epoch, the epoch's closing proof (below). Written after execution, in one batch per block.

| Node | Where | Kept |
| --- | --- | --- |
| built with `--features rocksdb`, `data_dir` set | RocksDB at `<data_dir>/blocks` | **everything**, never pruned; survives restarts; zstd-compressed on disk ([proposal 0003](proposals/0003-storage-growth.md)) |
| in memory | a bounded `MemKv` | the newest **4096** heights; older blocks and their receipt index entries are deleted as new ones arrive, so `btb_getBlock` for them is an error and block sync cannot serve them |

The history is separate from the chain state and not part of consensus. The record is written before the executed height is marked done, so a crash can leave a missing record only between the state commit and the write (reads return `null`, sync skips it, and the execution attestation window falls back to the chain state's roots for that height). The store also remembers the last 512 proposals of round leaders (and indexes executed blocks by consensus id) so that a node can answer consensus `SyncRequest`s for blocks its replica forgot in a restart; without that, every validator restarting at the same moment would lose the certified-but-uncommitted tip for good.

### Evidence and slashing

When a replica verifies double signing (`Evidence::DoubleVote` or `DoubleProposal`, see [CONSENSUS.md](CONSENSUS.md)), the node files it on chain:

- A validator node signs a `SubmitEvidence { epoch, evidence }` transaction with the reporter account (`reporter_key_file`, default the validator key's account; it pays `EVIDENCE_GAS` and receives the reward) and submits it like any transaction: mempool, gossip, block. See [CHAIN.md](CHAIN.md#staking-epochs-and-slashing) for the checks and the slash.
- **One submission per offender and epoch** per node (the chain slashes an operator once per epoch whatever the evidence, so a second one would only burn gas). The node never reports itself.
- Validators take turns: rank `(my index - offender index) mod n` waits `(rank - 1) * 150 ms`; before filing, a node checks the chain (`slashed_in_epoch`) and whether another node's valid `SubmitEvidence` for that offender was seen in gossip or a proposal in the last 3 s, and stands down if so. A node gives up on a report after 120 s. Failures (reporter cannot pay) are logged, not retried.
- `btb_status` has `evidence_submitted` (tx ids this node filed).

The slashed validator is jailed, so the next epoch's set (chosen at the epoch's last block) leaves it out; consensus continues with the remaining validators. The cluster test shows this with a byzantine double voter.

## Paid queries

A query costs a node real work, so a node with `query_pay` in `node.json` charges for `btb_query` calls that come in over HTTP (`crates/btb-node/src/query_pay.rs`, [proposal 0004](proposals/0004-market-data.md#paid-queries-on-validator-rpc)). Internal calls and every other method stay free.

- **Free quota.** `free_queries` per client and `window_ms`. The client is `X-Real-IP` when a proxy sets it (the RPC binds to loopback, so a public node always has a proxy in front; it must overwrite that header), else the peer address.
- **Then pay with a voucher.** Header `X-BTB-Voucher`: hex of a 120-byte payment-channel voucher (`btb-voucher`, the format edge nodes take, [EDGE.md](EDGE.md#payments)) for a channel whose payee is **this node's account**, the account of its consensus key (`btb_queryPay` returns it). The voucher must be for this chain, signed by the channel's payer, for an open channel that is not closing, and strictly raise amount and nonce. The query runs when the channel's cumulative amount covers everything charged so far plus `min_charge`.
- **Charge by work.** A query that ran is charged `max(min_charge, ceil(gas_used * price_per_mgas / 1,000,000))`; a query that failed is charged `min_charge`. The answer carries `charged` (decimal string; `"0"` inside the free quota). A charge above what the voucher covered is a debt the next voucher pays first (bounded by the query gas cap).
- **Refusals** are JSON-RPC errors with code `-32402` (`payment required: ...`, with the payee, price and minimum): quota used up, a bad, replayed, lower, wrong-chain, wrong-payee or forged voucher (refused even inside the quota), an unknown or closing channel, or a voucher too small for what is owed.
- **Settlement.** After each executed block the node closes every channel that earned at least `redeem_min` with a `ChannelOp::Close` carrying its best voucher, signed with the consensus key (nonce shared with its other system transactions; the account pays the Close's gas). The BTB goes to the node that served. The channel is then gone and further vouchers for it are refused.
- **State** is in memory: a restart forgets unsettled vouchers (they are still valid; the client's next voucher, which is cumulative, carries them). `btb_queryPay` (`[]`) returns the config, the payee and counters (`free_served`, `paid_served`, `refused`, `charged_total`, `unsettled`, `redeemed_total`, `open_channels`), or `null` when queries are free.

Tests: unit tests in `query_pay.rs` (quota and window reset, per-client quota, charge by gas with the minimum and debt, replayed, garbage, wrong-chain, wrong-payee, closing, unknown and forged vouchers refused without touching the quota, a deposit top-up re-reads the channel, redeem takes only channels above the minimum), and `crates/btb-node/tests/query_pay_cluster.rs` (four validators, the `counter` example, real HTTP: quota then `-32402`, a node without `query_pay` stays free, a channel opened to node 0, a paid query charged its gas, replayed and forged vouchers refused, the node closes the channel on chain by itself and its balance grows by what the client signed for).

## HTTPS actions and reports

Every validator also works for the oracle features that need the outside world (`crates/btb-node/src/actions.rs`, `reports.rs`; the driver glue is `driver/glue.rs`):

* **Actions.** Once per tick the driver looks at the chain's pending action requests ([ORACLES.md](ORACLES.md#3-custom-web-data-https-requests)). For each one it has not answered, a validator in the current set starts a worker thread (at most `max_inflight` at a time) that fetches under the node's `FetchPolicy`, runs the contract's transform and signs the result; the vote is gossiped and sits in the vote pool, and the proposer puts the votes the chain has not recorded yet into the block's `Batch` (an optional second trailing list after the price observations, at most 512; a batch without votes encodes as before). On execution the votes go into `Block::actions`. The driver thread never waits for the network.
* **`FetchPolicy`** (`NodeParams::fetch_policy`): `allow_http`, `allow_private`, `max_redirects`, `transform_gas`, `vm_memory`, `max_inflight`. The defaults are strict (https only, public addresses only, 3 redirects, 20M transform gas, 16 requests at once); `FetchPolicy::test_mode()` allows plain HTTP and local addresses, which the tests need. There is no config-file switch for the relaxed mode on purpose. The `https` cargo feature (on by default) pulls in the HTTP client; without it every fetch fails identically.
* **Reports.** After each pass the driver looks at the chain's new reports, signs each with this validator's share of the key of the report's epoch and gossips the partial; partials combine into the one group signature. See [ORACLES.md](ORACLES.md#4-btb-as-an-oracle-for-other-chains). Signatures are kept in memory; after a restart the node re-signs the reports still in state.

## JSON-RPC / HTTP

`POST /` with JSON-RPC 2.0, positional params, bytes as hex; `GET /status`. Binds to loopback only; there is no authentication or TLS (put a proxy in front).

| Method | Params | Result |
| --- | --- | --- |
| `btb_sendTransaction` | `[tx_hex]` (wire encoding, see [CHAIN.md](CHAIN.md#transactions)) | `{id}` |
| `btb_getReceipt` | `[tx_id]` | receipt (`status`, `gas_used`, `fee`, `output`, `height`) or `null` |
| `btb_getBlock` | `[height or "latest"]` | header fields, state roots, execution digest and receipts root, the height its claim attests, transaction ids |
| `btb_getBalance` | `[address]` | `{balance, nonce}` (balance as a string) |
| `btb_getName` | `[name]` (`alice` or `alice.btb`) | `{name, owner, deposit, listing}` or `null` |
| `btb_getNameOf` | `[address]` | `"alice.btb"` or `null` |
| `btb_getAccountSlots` | `[account]` | `[{commitment, admin, rotate}]` or `null`; public keys are never stored |
| `btb_query` | `[contract, function, args_hex?, caller?]` | `{output, gas_used}`, read-only via `Executor::query` on the head state |
| `btb_getEpoch` | `[epoch?]` | validator set in consensus order (operator, key, stake at epoch start, `jailed` now), start height, anchor |
| `btb_getBlocks` | `[before?, limit?]` | newest-first block summaries (height, hash, time, tx count, proposer, gas, fees); `limit` at most 100 |
| `btb_getTransaction` | `[tx_id]` | the transaction (kind, from, to, amount, function, nonce, gas limit) with block, index and receipt, or `null` |
| `btb_getAccount` | `[address]` | balance, nonce, bonded and unbonding stake, validator info (jailed), whether it is a contract |
| `btb_getAccountTxs` | `[address, limit?, before_height?]` | newest-first transactions that involve the account (sender, recipient or contract), with status and fee |
| `btb_status` | `[]` | height, epoch, round (view), leader, peers, mempool, `last_commit_latency_ms` (submit to commit for transactions submitted at this node), consensus and network counters, evidence |

`btb_oracleConfig` (current epoch, its key: origin, threshold, group key, holders; DKG window), `btb_oracleDkg` (the key generations on the board: window, committee, which dealers dealt and which were disqualified), `btb_oracleKeyChanges` (`[]`: every change of the group key after a degraded-mode recovery: epoch, height, old and new group key; `btb_oracleConfig` has a `degraded` field, `null` or the epoch, height, reachable holders and abandoned key, while the chain runs without a beacon), `btb_oracleBeacon` (`[height?]`: epoch, height, signature, seed; verify against the group key) `btb_oraclePrice` (`[pair]`: price as a decimal string, decimals, update height, reporters, `paused`) and `btb_oracleTwap` (`[pair, window]`: time-weighted average over the last `window` blocks; an error while the feed is paused) are read views of the oracles ([ORACLES.md](ORACLES.md)); `btb_oracleReport` (`[id]`: `null`, or `{id, chain_id, contract, height, epoch, data, message, group_key, signature}` of a report queued by `report_request`; `signature` is `null` until the committee's partials are combined, `group_key` the 48-byte compressed BLS key it verifies under, `message` the bytes that were signed; [ORACLES.md](ORACLES.md#4-btb-as-an-oracle-for-other-chains)) and `btb_actionRequests` (`[]`: `{pending: [{id, requester, contract, function, url, created, deadline, escrow, votes}], inflight, pooled_votes}`, the pending HTTPS action requests and this validator's work on them); `btb_status` has an `oracle` section (holds a share, blocks waiting for their beacon, rejected partials, DKG deals and complaints sent). `btb_dexConfig`, `btb_dexAssets`, `btb_dexPairs`, `btb_dexPair`, `btb_dexBook`, `btb_dexAccount`, `btb_dexBalance` are read views of the native DEX ([CHAIN.md](CHAIN.md#native-dex); amounts are decimal strings, `btb_dexAccount` lists open orders and closed-order results, `btb_dexBook` the open asks and bids and recent clearing prices) and `GET /dex` serves its page (`examples/native-dex`). `btb_channel` (`[channel_id]`: payer, payer key, payee, deposit, expiry height, closing state of a payment channel, or `null`; edge and hosting nodes check vouchers against it) is a read view of payment channels. `btb_storageConfig`, `btb_storageNodes`, `btb_storageFile`, `btb_storageFiles` and `btb_storageDuties` are read views of storage nodes and stored files ([STORAGE.md](STORAGE.md#rpc-views)). `GET /explorer` serves the embedded block explorer page ([TESTNET.md](TESTNET.md)). The explorer methods read the block history: the block store keeps an account index (`'A' || address || height || tx index`, one entry per account a transaction involves, deleted with the block when a memory node prunes).

`btb_getBlock` and `btb_getReceipt` read the block history below; for a height a memory node has pruned, `btb_getBlock` returns an error naming the range it keeps (a height not reached yet gives `null`). Queries run on the driver thread between consensus events, bounded by `query_gas`.

## Measured finality

`cargo test -p btb-node --test cluster -- --nocapture` runs 4 validators in one process over real QUIC on localhost (debug build). `FINALITY` lines are submit-to-commit as seen by the submitting node, cold submits spread over all four nodes:

| Setup | median | max |
| --- | --- | --- |
| localhost, 4 validators | ~50 ms | ~95 ms |
| across epoch boundaries (8-block epochs) | ~50 ms | ~60 ms |
| 100 ms one-way delay injected on every message (`test_one_way_delay_ms`) | ~0.7 s | ~0.8 s |

Best case is about five one-way delays: gossip to the leader, proposal, votes, the next proposal, its votes. So ~1 s holds up to roughly 200 ms one-way latency. The injected delay is an emulation on one machine; separate hosts over the internet are not measured yet. With one validator of four down, rounds it leads cost a round timeout (5 sequential transfers took about 2.8 s with a 500 ms timeout).

## Tests

`crates/btb-node/tests/cluster.rs` (about 30 s in total, run one cluster at a time):

- four nodes agree on a transfer and a deploy plus counter calls (same block hash and state root);
- a killed validator does not stop finality; restarted on its data it catches up through sync across epoch boundaries and shows no equivocation;
- a validator offline for 11 epochs of 4 blocks (more than the 8 ended instances peers keep) catches up with block sync, with identical state and blocks;
- a byzantine double voter gets one `SubmitEvidence` per node at most, exactly one accepted, is jailed and left out of the next epoch's set, and finality continues;
- the sync server's answers verify with an independently built validator context; forged, tampered, truncated, unsolicited and out-of-range sync frames are rejected or ignored without harming progress;
- with `--features rocksdb` (`cargo test -p btb-node --features rocksdb -- --test-threads=1`): the same offline-node scenario with state and history in RocksDB (history of every height present after the restart, receipts from before the restart), then a restart of all four nodes from disk;
- a validator that sends garbage, floods and signs two votes per round does not stop progress; honest nodes record double-vote evidence and count dropped frames;
- consensus instances rotate every epoch (8-block epochs); the first block of every epoch attests the previous epoch's last block, and all nodes record identical digests and receipts roots;
- a validator whose executor diverges from a height on (fault injection) does not stop the other three, never gets its result attested, and stops with a state divergence at the first committed block that contradicts it;
- finality with emulated WAN latency.

`crates/btb-node/tests/actions.rs` (a local HTTP server, no external network: fetch, transform, SSRF rules, redirects, timeouts, size caps), `crates/btb-node/tests/actions_cluster.rs` (about 5 s, builds `examples/actions`: four validators fetch a changing page, the transform makes them agree and the callback gets the result; with no transform they disagree and the callback gets `STATUS_DISAGREEMENT`; a server slower than the request's time limit gives an agreed `timeout` failure; a host outside the allowlist is refused by the chain), `crates/btb-node/tests/reports_cluster.rs` (about 4 s: reports signed by the committee and verified with the 48-byte group key only, even with a validator down) and `crates/btb-node/tests/oracle_cluster.rs` (about 40 s, builds `examples/oracle`): four validators with the beacon and price feeds running (dice rolls and 32-byte draws through different nodes are all valid and distinct, the unmarked mutation and the query are refused, the price is the stake-weighted median and readable from a query and a mutation, beacons verify under the group key and are equal on every node, no partial is rejected); one validator down (beacon and prices stay live, 3 of 4); one validator reporting garbage prices (the median stays in the honest range); validators fetching from local mock exchanges in three answer shapes while one validator's sources all lie and another has one lying source of three (the price stays exactly the honest median); `crates/btb-node/tests/price_sources.rs` covers the adapters on fixtures, malformed, oversized and slow answers, the SSRF rules, staleness, outliers and the non-blocking background fetcher; a validator that starts late block-syncs and fetches every beacon it needs from its peers. Two more cluster tests run the on-chain DKG for real: five validators generate the beacon key at genesis (no beacon inside the window, every node derives its share, the board shows all five deals), one of them unbonds, and the nodes walk through epochs 1 to 3 with resharing each time (one group key throughout, the leaver absent from the later committees, beacons of every epoch verifying under that key and equal on all nodes, no rejected partial); and a validator restarted mid-run recovers its share and deals again in the next resharing. Unit tests in `oracle.rs` cover the frame codec, partial release only at commit and only once, keys per epoch (a partial of a holder that is not in the epoch's key is ignored, a partial waits for its key), forged, misattributed and out-of-window partials, peer-supplied beacons, and observation acceptance.

Unit tests cover `attest` (claim encoding, receipts root, digest chain, claims for the wrong height or digest), the payload check, frame parsing, the safety and execution files, the block record encoding and pruning, and `sync::verify` (blocks without a well-formed claim, valid chains, gaps in rounds, missing proof, forged and short QCs, QCs signed in another epoch, truncated and altered payloads, dropped blocks, wrong start).

Manual check, 4 processes built with `--features rocksdb` (`init-testnet`, epoch length 8): `kill -9` of node 3, 45 s offline (17 epochs, 139 blocks behind), restart on the same data directory. It block-synced 149 blocks, rejoined consensus, and all four nodes returned the same block at the same height; `btb_getBlock` for old heights worked on every node from disk.

## Limits

- Epoch changes work for validators that stay in the set. A node that is not in an epoch's set only observes: it follows the chain by block sync (a hosting node), but joining a running network at a boundary without replaying from genesis still needs state sync from a snapshot, which does not exist. Block sync has no bound on how far a *validator* can be behind, but it needs peers that kept the history (RocksDB nodes keep all of it; memory nodes 4096 heights) and a replay of every block.
- The closing proof of an epoch is built from tail blocks the node saw and from its replica's newest QC; a node that never saw them (and did not receive the epoch through block sync) cannot serve the last block of that epoch to others, who then ask another peer.
- A failed or lost `SubmitEvidence` is not retried; another validator's report, or the offender's next offence, covers it. The evidence window is the unbonding period.
- The block history is not atomic with chain state: a crash can leave one height missing. Peers' network addresses are configured by hand in `peers`; new validators' addresses are not discovered.
- Validator votes are all-to-all (`O(n^2)`), fine for tens of validators.
