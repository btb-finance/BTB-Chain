# Design proposals

Design changes go through a Design Proposal before code (see [AGENTS.md](../../AGENTS.md) and [CONTRIBUTING.md](../../CONTRIBUTING.md)). A proposal is a short document in this folder that states a problem, compares options, recommends one and says how the result will be tested.

## Process

1. **Write it.** Copy the shape of [0001](0001-consensus-fast-path.md): status, problem, precise definitions, options compared, recommendation with phases, tests, affected files, open questions. Number proposals in order (`NNNN-short-name.md`). No code in a proposal; pseudo-structures are fine.
2. **Open a Design Proposal issue.** Every proposal is also opened as a *Design Proposal* issue on GitHub **by a maintainer**, linking the file. Discussion happens in the issue; the file is updated to match the outcome.
3. **Status.** The first line of each proposal carries one status:
   - **Draft**: under discussion, nothing may rely on it.
   - **Accepted**: a maintainer has agreed in the issue; implementation PRs may cite it. The PR that implements a phase updates the matching files in `docs/` (as always) and ticks the ROADMAP item only when the whole item is done.
4. **Security impact.** Proposals touching the VM, consensus, cryptography, tokenomics or cross-chain must have a "Safety" section and a list of failure-case tests (see AGENTS.md working rules).

## Index

| # | Title | Status |
| --- | --- | --- |
| [0001](0001-consensus-fast-path.md) | Consensus-level fast path for owner-only transactions | Draft |
| [0002](0002-accounts.md) | Named accounts with hidden, rotating keys (names, passkeys, recovery, post-quantum path) | Draft; phases A and B built, phase E ML-DSA-44 built |
| [0003](0003-storage-growth.md) | Keep node storage small: compression, pruning, tiers, snapshots, smaller transactions | Draft; phase A built |
| [0004](0004-market-data.md) | Market data: data providers, stock tables, one-call payloads | Accepted; phases A and B0 built |
| [0005](0005-open-data-feeds.md) | Open data feeds: any validator adds any feed, readers pay the reporters | Accepted; phases A and B built |
| [0006](0006-defi-yield-data.md) | DeFi yield data: BTB Finance as the first data provider (pools, stats, token grades, yields, risk grades) | Draft; phase M0 built |
