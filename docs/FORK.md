# Fork it: check BTB Chain and run your own chain

BTB Chain is MIT licensed. You can fork it, check that it works with one command, and run your own chain with your own chain id, all on your own machine or in a browser.

## 1. Fork

Press **Fork** on [github.com/btb-finance/BTB-Chain](https://github.com/btb-finance/BTB-Chain).

## 2. Open it

**In the browser, nothing to install:** on your fork press **Code > Codespaces > Create codespace**. The container comes with Rust; the first build fetches the pinned toolchain by itself.

**On your machine:** you need Git, `curl` and Rust via [rustup](https://rustup.rs) (it installs the pinned toolchain on first use), and about 4 GB of free disk.

```bash
git clone https://github.com/<you>/BTB-Chain.git
cd BTB-Chain
```

## 3. Check it

```bash
scripts/check.sh
```

This runs the execution layer's tests, starts a private 4-validator network on `127.0.0.1`, waits until it has made 20 blocks, checks that every validator holds the same block 20, and stops. It ends with `PASS` or `FAIL` and the reason. `--no-tests` skips the tests (about 15 seconds after a build), `--chain-id N` checks your own chain id.

## 4. Run your chain

```bash
scripts/testnet-local.sh --chain-id 4242 --release
```

Pick your own chain id: every transaction signs it, so a signature made for your chain is useless on BTB Chain and the other way round. When it prints `BTB local testnet is running`, open the explorer at `http://127.0.0.1:8545/explorer` and the faucet at `http://127.0.0.1:8080/` (in a codespace, the **Ports** tab opens them). Then deploy a token and call it with [QUICKSTART.md](QUICKSTART.md), from step 3.

## 5. Make it yours

| What | Where |
| --- | --- |
| Chain id | `--chain-id` above |
| Validators, ports, epoch length | `scripts/testnet-local.sh --help` |
| Stake, gas price, balances, oracles | `genesis.json` in the network directory, before the first start ([NODE.md](NODE.md#run-a-local-4-validator-testnet)) |
| Total supply and units | `TOTAL_SUPPLY`, `UNITS_PER_BTB` in `crates/btb-chain/src/lib.rs` |
| Gas costs | the `*_GAS` constants in the same file |

After changing code, run `scripts/check.sh` again, and `cargo test --workspace` for everything.

## Good to know

- **It is a local network.** State lives in memory and is gone when the nodes stop (build with `--features rocksdb` to keep it, see [NODE.md](NODE.md)). Running validators on separate machines over the internet is planned, not done ([TESTNET.md](TESTNET.md)).
- **Give your chain its own name.** The MIT license lets you use, change and share the code; keep the `LICENSE` file with its copyright notice. Please do not present a fork as BTB Chain.
- Found a bug or made something better? Pull requests to the original are welcome.
