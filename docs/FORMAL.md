# Formal proofs

The core rules of BTB Chain are modelled in [Lean 4](https://lean-lang.org) and their key properties are proved. A proof covers *every* case (every order book, every message order, every program), where a test covers the cases someone thought of. The Lean kernel checks every step.

**This is not yet a proof of the whole chain.** Read [what is not proved](#what-is-not-proved) before quoting it.

## Check it yourself

```bash
scripts/formal.sh
```

```bash
cargo test -p btb-tests --test formal
```

```bash
scripts/kani.sh
```

The first checks every proof (needs [Lean](https://lean-lang.org/install); the version is pinned in `formal/lean-toolchain`, and there are no other dependencies). The second runs the Rust code against answers computed by the Lean models. The third proves properties of the Rust code itself with [Kani](https://github.com/model-checking/kani). CI runs all three.

## What is proved

### Consensus ([`Consensus.lean`](../formal/BTB/Consensus.lean), [`Quorum.lean`](../formal/BTB/Quorum.lean))

For any number of validators, any stakes, any message delays or losses, and faulty validators that sign anything:

| Theorem | In words |
| --- | --- |
| `no_forks` | With less than 1/3 of the stake faulty, two finalized blocks at one height are the same block |
| `no_reorgs` | A finalized block is never contradicted by anything finalized later |
| `honest_never_double_votes` | An honest validator never signs two blocks in one round, so it cannot be slashed for it |
| `conflicting_certificates_expose_a_third` | If two blocks are ever certified in one round, more than 1/3 of the stake signed both, which is slashing evidence. No fault bound assumed |
| `listed_stake` | Repeating a voter cannot inflate a certificate |
| `finalization_happens` | The model can finalize blocks, so the theorems above are not empty |

### Epoch changes ([`Epoch.lean`](../formal/BTB/Epoch.lean))

Every node moves through epochs at its own pace and takes each validator set from the chain *it* finalized. No two nodes are assumed to agree on anything. Faulty validators may sign for past and future epochs. In every epoch that some node reaches, less than 1/3 of that epoch's stake is faulty.

| Theorem | In words |
| --- | --- |
| `no_forks_across_epochs` | Two nodes that commit a block at the same height commit the same block, whatever epochs they are in and however often the validator set changed |
| `no_reorgs_across_epochs` | A committed block is never contradicted in any later epoch |
| `one_history`, `one_set_per_epoch` | Nodes go through the same epochs, with the same validator set and the same last block in each |
| `honest_never_slashable` | An honest validator signs at most one block per epoch and round. No fault bound assumed |
| `epoch_change_happens` | The model can change its validator set and go on finalizing, so the theorems above are not empty |
| `fixed_at_end_is_slashable` | A validator set fixed at the end of an epoch stays slashable for all it signs in the next one |
| `early_fix_gap`, `early_fix_window`, `early_fix_repair` | A set fixed *earlier* does not: see below |

**Open problem found by this proof.** On a chain with a beacon DKG, the next validator set is locked `dkg_window` blocks before the epoch ends. A validator that unstakes after the lock still votes in the next epoch, but its stake is released exactly one epoch length before evidence about that epoch expires. In that last stretch evidence is accepted and slashes nothing. This was reproduced with the real executor. Stake is slashable for at least `unbonding_blocks - epoch_len` blocks after an offence, not `unbonding_blocks`: with the defaults (1,209,600 and 600) that is 10 minutes less than 14 days, but with `unbonding_blocks = epoch_len`, which the configuration allows, it can be nothing. `early_fix_repair` proves that holding such stake one epoch longer closes the gap. The chain does **not** do that yet.

### Money ([`Ledger.lean`](../formal/BTB/Ledger.lean), [`Chain.lean`](../formal/BTB/Chain.lean))

| Theorem | In words |
| --- | --- |
| `supply_is_fixed` | No sequence of transfers, fees, staking, unbonding, slashing or channel operations changes the total supply |
| `balances_fit_u64`, `no_overflow` | No bucket can overflow 64 bits, so the overflow errors are unreachable |
| `unstake_cannot_outrun_evidence` | Stake withdrawn in an epoch stays locked as long as evidence about that epoch, or an earlier one, is accepted |
| `reward_le_slashed` | A reporter never earns more than was slashed |
| `settle_exact` | A channel pays the claim to the payee and all the rest to the payer, once |
| `payee_can_claim`, `finalize_waits` | Until the challenge period (600 blocks) ends, the payee can always collect a valid voucher |
| `payer_can_exit` | After it, the payer can always close |

### Native DEX ([`Dex.lean`](../formal/BTB/Dex.lean), [`Wide.lean`](../formal/BTB/Wide.lean))

| Theorem | In words |
| --- | --- |
| `clear_order_independent` | Price and fills depend only on the *set* of orders: reordering transactions inside a batch gains nothing |
| `clear_maximizes_volume` | No price at all would trade more |
| `clear_respects_limits` | Nobody trades at a price worse than their limit (rounding: a bid pays at most one quote unit more than the exact product) |
| `ration_fair` | A rationed order gets its proportional share, rounded down or one unit more |
| `bid_within_escrow` | A bid never pays more than it escrowed, so that chain-stopping error is unreachable |
| `quote_conserved`, `base_conserved` | Paid = received + fees and dust, exactly |
| `mulDiv_exact`, `checked_iff` | The hand-written 256-bit arithmetic is exact and refuses exactly what does not fit |

### Virtual machine ([`Vm.lean`](../formal/BTB/Vm.lean))

An executable specification of the decoder, gas costs, arithmetic and `step`.

| Theorem | In words |
| --- | --- |
| `run_terminates` | Every program stops within `gas left + 1` instructions |
| `run_frame` | Gas used never passes the limit; memory size and `x0` never change |
| `step_trap` | A trap leaves registers, memory and `pc` as they were |
| `store_isolated` | A store changes only the bytes it addresses, inside the memory |
| `mulhu_mul`, `divu_remu`, `div_by_zero`, `div_overflow` | Multiplication and division follow RISC-V, edge cases included |

### Data ([`Merkle.lean`](../formal/BTB/Merkle.lean), [`Codec.lean`](../formal/BTB/Codec.lean), [`Index.lean`](../formal/BTB/Index.lean))

| Theorem | In words |
| --- | --- |
| `no_lies` | An answer accepted by `verify` is the value the state tree holds (or its absence), unless the strings hashed in that very check contain a SHA-256 break |
| `prove_verifies` | The honest proof is always accepted, for present and absent keys |
| `decodeAll_enc`, `decodeAll_eq_some` | Decoding inverts encoding, and each value has exactly one valid encoding (no malleability) |
| `index_entry_order`, `beBytes_lt`, `i64_lt` | Byte order of index keys equals value order, so range queries are right |

## What is proved about the Rust code itself

[Kani](https://github.com/model-checking/kani) checks the compiled Rust, not a model, for *every* input in the stated range. It also proves that nothing in the checked code panics, overflows or indexes out of bounds.

| Proof | In words | Range |
| --- | --- | --- |
| `decode_is_total_and_well_formed` ([VM](../crates/btb-vm/src/proofs.rs)) | The instruction decoder never panics, names only real registers, and every instruction costs gas | All 2^32 instruction words |
| `step_is_safe` | One VM step never panics, never passes the gas limit, always costs gas, keeps `x0` zero; a trap leaves registers, memory and `pc` alone | Any registers, `pc`, gas and program; 16 bytes of memory |
| `charge_gas_is_safe` | A gas charge is all or nothing and cannot overflow | All values |
| `guest_reads_stay_inside` | A contract cannot read outside its memory | Any address and length; 16 bytes of memory |
| `integers_…`, `addresses_…`, `options_and_bools_…`, `vectors_are_canonical` ([codec](../crates/btb-codec/src/proofs.rs)) | Decoding never panics, and what decodes re-encodes to the same bytes | Every input up to 17, 33, 5 and 7 bytes |
| `reader_never_reads_past_the_end` | A hostile length prefix cannot cause an out-of-bounds read | Any length; inputs up to 8 bytes |
| `mul_wide_never_overflows` ([DEX](../crates/btb-chain/src/dex.rs)) | No step of the 256-bit multiplication overflows | All pairs of `u128` |

Lean and Kani complement each other: Lean covers unbounded sizes and whole protocols but on models, Kani covers the real code but in bounded sizes.

## How the proofs relate to the Rust code

The Lean theorems are about models written by reading the Rust. Lean does not see the Rust. Two things keep them together:

1. **Vectors.** `formal/Vectors.lean` runs the models on 4,200 pseudo-random inputs. `crates/btb-tests/tests/formal.rs` requires the same answers from the real DEX clearing, 256-bit arithmetic, index encoding, codec, VM `step` and epoch arithmetic. This is testing: strong evidence, not proof.
2. **Review.** The consensus, money and Merkle models have **no** vectors. They match the Rust by reading only; each file says which function each part models.

`formal/BTB/Audit.lean` fails the build if anything relies on an unfinished proof (`sorry`) or on any axiom beyond Lean's three standard ones.

## What is assumed

- Ed25519 signatures cannot be forged; different blocks, accounts and orders have different SHA-256 ids.
- Validators persist their safety state before sending (`SafetyStorage`), so a crash does not forget a vote.
- Consensus theorems other than accountability and `honest_*` need less than 1/3 faulty stake. A validator counts as faulty for an epoch if it *ever* signs dishonestly for it, also years later, so a new node must start from a recent trusted checkpoint (weak subjectivity).
- Executing the same blocks gives the same next validator set.
- The Rust compiler, the operating system, the hardware and the Lean kernel are correct.

## What is not proved

- **That the Rust code equals the models** (see above). Kani proves safety properties of parts of the VM, codec and DEX arithmetic, not equality with the models. Transaction decoding, networking, mempool, block execution and the consensus code have no proofs about the Rust itself.
- **Liveness**: that blocks keep coming once the network is stable. Tested in the simulator only.
- **How the next validator set is chosen** (`select_set`, rewards). The epoch proofs hold for any deterministic choice.
- **Merkle updates**: that `apply` builds the right tree. The proofs cover reading and verifying.
- **Money in other modules**: storage, hosting bonds, names, feeds, actions, vaults and user tokens. `supply_is_fixed` admits their moves of BTB but assumes that they *are* moves; the supply check in the tests covers that. Moving stored DEX escrows between batches is not modelled either.
- **Parallel execution** giving the same result as sequential.
- **Cryptography** (Ed25519, SHA-256, BLS, FROST, DKG, ML-DSA), **networking**, storage nodes, erasure coding, cross-chain, oracles, SDKs, CLI.
- **Contracts** written by users.

## Changing proved code

If a change makes `formal.rs` or `scripts/formal.sh` fail, either the change has a bug or the rule changed on purpose. In the second case update the model and its proofs in the same pull request, then:

```bash
scripts/formal.sh --write
```

Good next steps, most valuable first: Kani on transaction and network message decoding, [Verus](https://github.com/verus-lang/verus) on the consensus voting rules in Rust, vectors for channels and Merkle proofs, Merkle `apply`, parallel = sequential execution, liveness.
