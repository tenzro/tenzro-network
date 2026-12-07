//! Escrow system for pre-funded settlements with release conditions.
//!
//! # On-chain primitive
//!
//! Escrow is a **consensus-mediated** primitive. Funds are locked on-chain at
//! a vault address derived deterministically from the escrow id; only the
//! original signing payer can later release funds to the payee or refund them
//! to themselves. The Native VM is the source of truth for funds and state.
//!
//! Clients submit signed `CreateEscrow` / `ReleaseEscrow` / `RefundEscrow`
//! transactions through the standard transaction pipeline (mempool → block →
//! VM dispatch). The convenience RPC handlers `tenzro_createEscrow` and
//! `tenzro_releaseEscrow` have been removed; the only writes are signed
//! transactions.
//!
//! ## Deterministic identifiers
//!
//! - **`escrow_id`** = `SHA-256("tenzro/escrow/id" || payer || nonce_le)`,
//!   derived by the VM at `CreateEscrow` execution time and surfaced via the
//!   receipt log.
//! - **Vault address** = `Address(SHA-256("tenzro/escrow/vault" || escrow_id))`.
//!   Has no private key. Release/refund payouts are a privileged VM operation
//!   that calls `state.set_balance` directly via a single auditable helper,
//!   never via normal `TnzoToken::transfer`.
//!
//! ## Authorization invariants (enforced by VM)
//!
//! - `CreateEscrow.from` must match the signing payer (verified at mempool
//!   admission). The payload has no separate `payer` field.
//! - `ReleaseEscrow` requires status `Funded`, not expired, a proof that
//!   satisfies the recorded `release_conditions`, and a sender those
//!   conditions name: the payee for `ProviderSignature`, the payer or the
//!   payee for `BothSignatures` (both must send one), the payer or the named
//!   executor for `Executor`, any account for `QuorumAttestation` (the
//!   committee's signatures authorise it), the payer otherwise.
//! - `RefundEscrow` requires status `Funded` and a sender that is the payer,
//!   the payee of a `Stream`, or any account once the escrow is past its
//!   expiry by the governed close grace. Nothing is refunded before expiry,
//!   except the part of a `Stream` not yet due.

//!
//! The record lives only in VM state at `escrow:<id>` under the system
//! address; readers load it from state, and list by payer or payee from the
//! `EscrowCreated` event log.

use crate::error::{Result, SettlementError};
use serde::{Deserialize, Serialize};
use tenzro_types::asset::AssetId;
use tenzro_types::primitives::{Address, Timestamp};
use tenzro_types::settlement::{ReleaseConditions, ServiceProof};
use tracing::debug;

/// Status of an escrow account
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EscrowStatus {
    /// Funds are locked in escrow
    Funded,
    /// Funds have been released to payee
    Released,
    /// Funds have been refunded to payer
    Refunded,
    /// Escrow has expired
    Expired,
}

/// An escrow account holding funds for a settlement
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EscrowAccount {
    /// Unique escrow identifier
    pub escrow_id: String,
    /// Address of the payer (funds locked from this address)
    pub payer: Address,
    /// Address of the payee (funds will be released to this address)
    pub payee: Address,
    /// Amount held in escrow
    pub amount: u128,
    /// Asset being held: `TNZO` or a token id, `0x`-prefixed hex.
    pub asset_id: AssetId,
    /// USD price of the whole amount, micro-units, as the payer signed it
    /// at creation. Required for an asset other than TNZO: each claim's
    /// settlement fee is charged in TNZO on its share of this price.
    pub usd_e6: u64,
    /// Timestamp when escrow was created
    pub created_at: Timestamp,
    /// Timestamp when escrow expires
    pub expires_at: Timestamp,
    /// Current status
    pub status: EscrowStatus,
    /// Conditions for release
    pub release_conditions: ReleaseConditions,
    /// Total already paid to the payee through voucher claims. The payee may
    /// claim up to `amount`; a refund after expiry returns `amount - claimed`.
    pub claimed: u128,
    /// For an escrow both parties approve: the party whose release
    /// transaction came first. The other party's release completes it.
    pub approved_by: Option<Address>,
    /// An opaque reference the payer set at creation, so the application
    /// that opened the escrow can find it again (a task milestone, a session).
    #[serde(default, with = "tenzro_types::settlement::opt_hex32")]
    pub reference: Option<[u8; 32]>,
}

impl EscrowAccount {
    /// Creates a new escrow account
    pub fn new(
        payer: Address,
        payee: Address,
        amount: u128,
        asset_id: AssetId,
        expires_at: Timestamp,
        release_conditions: ReleaseConditions,
    ) -> Self {
        Self {
            escrow_id: uuid::Uuid::new_v4().to_string(),
            payer,
            payee,
            amount,
            asset_id,
            usd_e6: 0,
            created_at: Timestamp::now(),
            expires_at,
            status: EscrowStatus::Funded,
            release_conditions,
            claimed: 0,
            approved_by: None,
            reference: None,
        }
    }

    /// Checks if the escrow has expired
    pub fn is_expired(&self) -> bool {
        Timestamp::now() > self.expires_at
    }

    /// Checks if the escrow can be released
    pub fn can_release(&self) -> bool {
        self.status == EscrowStatus::Funded && !self.is_expired()
    }

    /// Checks if the escrow can be refunded: only once it has expired, so the
    /// payer cannot pull funds from under a payee still performing.
    pub fn can_refund(&self) -> bool {
        self.status == EscrowStatus::Funded && self.is_expired()
    }
}

/// Stand-alone verification of release conditions against a proof.
///
/// Run by the Native VM during `ReleaseEscrow` execution, after it has
/// admitted the caller the escrow's kind names. Every party authorises with
/// its own signed transaction (an ML-DSA-65 account signature);
/// no key carried in the proof stands for a party, so for those kinds the
/// proof asks for nothing.
pub fn verify_release_conditions(
    conditions: &ReleaseConditions,
    proof: &ServiceProof,
) -> Result<()> {
    match conditions {
        ReleaseConditions::ConsumerSignature
        | ReleaseConditions::ProviderSignature
        | ReleaseConditions::BothSignatures
        | ReleaseConditions::Timeout => Ok(()),
        // The payer releasing a hash-locked escrow early is its own consent;
        // the payee's path is the preimage claim.
        ReleaseConditions::HashLock { .. }
        | ReleaseConditions::Stream { .. }
        | ReleaseConditions::Executor { .. } => Ok(()),
        ReleaseConditions::Custom { condition } => {
            if proof.proof_data.is_empty() {
                return Err(SettlementError::InvalidProof(
                    "No proof data for custom condition".to_string(),
                ));
            }
            debug!("Verifying custom condition: {}", condition);
            Ok(())
        }
        ReleaseConditions::QuorumAttestation { .. } => Err(SettlementError::InvalidProof(
            "a quorum-attested escrow is released only by the on-chain ReleaseEscrow \
             transaction, which binds the attestation to the escrow id"
                .to_string(),
        )),
    }
}

// ---------------------------------------------------------------------------
// Accounting core
//
// The arithmetic and state transitions of an escrow and of the payee's view
// of a payment channel, with no storage, signatures or clock in them. The
// ledger (tenzro-vm) and the payee's session manager (tenzro-payments) call
// these for every step; the Kani harnesses in crates/tenzro-vm/proofs/escrow.rs
// prove their invariants for every input. See docs/verification/escrow-accounting.md.
// ---------------------------------------------------------------------------

/// The numbers and state of an escrow that decide what it may pay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Position {
    /// What the payer locked.
    pub amount: u128,
    /// What has been paid to the payee so far.
    pub claimed: u128,
    /// Lifecycle state.
    pub status: EscrowStatus,
    /// Expiry, Unix milliseconds.
    pub expires_at_ms: i64,
}

/// One accepted transition: what leaves the vault and what the record holds
/// afterwards.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Step {
    /// Paid to the payee by this step, before any fee is taken from it.
    pub to_payee: u128,
    /// Returned to the payer by this step.
    pub to_payer: u128,
    /// The record's `claimed` after the step.
    pub claimed: u128,
    /// The record's status after the step.
    pub status: EscrowStatus,
}

/// Why a transition is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The escrow was already released, refunded or expired.
    NotFunded,
    /// The escrow has expired; what is left belongs to the payer.
    Expired,
    /// The escrow has not expired, so it cannot be refunded yet.
    NotExpired,
    /// The voucher promises more than the escrow holds.
    VoucherExceedsEscrow,
    /// The claim asks for more than its voucher promises.
    ClaimExceedsVoucher,
    /// The claim does not go past what was already claimed.
    ClaimDoesNotAdvance,
    /// A stream has accrued nothing that is still unpaid.
    NothingAccrued,
    /// The step would pay more than the escrow holds: the record or the
    /// amount handed in is unsound.
    Overdrawn,
}

impl Position {
    /// The status of a still-open escrow once `claimed` has been paid.
    fn status_at(&self, claimed: u128) -> EscrowStatus {
        if claimed == self.amount {
            EscrowStatus::Released
        } else {
            EscrowStatus::Funded
        }
    }

    /// A claim of `claim` in total under a voucher for `cumulative` in total:
    /// pays the payee what the claim adds to what was already claimed.
    pub fn claim_voucher(
        &self,
        now_ms: i64,
        cumulative: u128,
        claim: u128,
    ) -> std::result::Result<Step, Refusal> {
        if self.status != EscrowStatus::Funded {
            return Err(Refusal::NotFunded);
        }
        // A claim after expiry would race the payer's refund of the remainder.
        if now_ms > self.expires_at_ms {
            return Err(Refusal::Expired);
        }
        if cumulative > self.amount {
            return Err(Refusal::VoucherExceedsEscrow);
        }
        if claim > cumulative {
            return Err(Refusal::ClaimExceedsVoucher);
        }
        if claim <= self.claimed {
            return Err(Refusal::ClaimDoesNotAdvance);
        }
        Ok(Step {
            to_payee: claim - self.claimed,
            to_payer: 0,
            claimed: claim,
            status: self.status_at(claim),
        })
    }

    /// Release before expiry: pays the payee everything not yet claimed.
    pub fn release(&self, now_ms: i64) -> std::result::Result<Step, Refusal> {
        if self.status != EscrowStatus::Funded {
            return Err(Refusal::NotFunded);
        }
        if now_ms > self.expires_at_ms {
            return Err(Refusal::Expired);
        }
        let rest = self
            .amount
            .checked_sub(self.claimed)
            .ok_or(Refusal::Overdrawn)?;
        Ok(Step {
            to_payee: rest,
            to_payer: 0,
            claimed: self.amount,
            status: EscrowStatus::Released,
        })
    }

    /// What a stream that has accrued `accrued` in total still owes its payee:
    /// never more than the escrow holds unclaimed.
    pub fn stream_due(&self, accrued: u128) -> u128 {
        accrued.min(self.amount).saturating_sub(self.claimed)
    }

    /// A stream claim of `due`: pays the payee what has accrued unpaid.
    pub fn claim_stream(&self, due: u128) -> std::result::Result<Step, Refusal> {
        if self.status != EscrowStatus::Funded {
            return Err(Refusal::NotFunded);
        }
        if due == 0 {
            return Err(Refusal::NothingAccrued);
        }
        let claimed = self
            .claimed
            .checked_add(due)
            .filter(|c| *c <= self.amount)
            .ok_or(Refusal::Overdrawn)?;
        Ok(Step {
            to_payee: due,
            to_payer: 0,
            claimed,
            status: self.status_at(claimed),
        })
    }

    /// Refund: a stream (`accrued` is what it still owes its payee) closes at
    /// any time, anything else only after expiry. The payee is paid what
    /// accrued and the payer gets back exactly the rest.
    pub fn refund(&self, now_ms: i64, accrued: Option<u128>) -> std::result::Result<Step, Refusal> {
        if self.status != EscrowStatus::Funded {
            return Err(Refusal::NotFunded);
        }
        if accrued.is_none() && now_ms <= self.expires_at_ms {
            return Err(Refusal::NotExpired);
        }
        let accrued = accrued.unwrap_or(0);
        let claimed = self
            .claimed
            .checked_add(accrued)
            .filter(|c| *c <= self.amount)
            .ok_or(Refusal::Overdrawn)?;
        Ok(Step {
            to_payee: accrued,
            to_payer: self.amount - claimed,
            claimed,
            status: EscrowStatus::Refunded,
        })
    }
}

/// What a stream paying `rate_per_epoch` each `epoch_ms` has accrued between
/// `created_ms` and `until_ms`, less the rate over `withheld_ms` of time it
/// was judged unavailable. Whole epochs only; saturates instead of overflowing.
pub fn stream_accrued(
    rate_per_epoch: u128,
    epoch_ms: u64,
    created_ms: i64,
    until_ms: i64,
    withheld_ms: u128,
) -> u128 {
    let elapsed = until_ms.saturating_sub(created_ms).max(0) as u64;
    let epochs = elapsed / epoch_ms.max(1);
    let withheld = rate_per_epoch.saturating_mul(withheld_ms) / u128::from(epoch_ms.max(1));
    rate_per_epoch
        .saturating_mul(u128::from(epochs))
        .saturating_sub(withheld)
}

impl EscrowAccount {
    /// The numbers and state the accounting core works on.
    pub fn position(&self) -> Position {
        Position {
            amount: self.amount,
            claimed: self.claimed,
            status: self.status,
            expires_at_ms: self.expires_at.0,
        }
    }

    /// Write an accepted step into the record.
    pub fn settle(&mut self, step: &Step) {
        self.claimed = step.claimed;
        self.status = step.status;
    }
}

/// The payee's view of a payment channel: an escrow and the cumulative
/// vouchers accepted against it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Channel {
    /// The cap: the escrow amount.
    pub deposit: u128,
    /// Highest cumulative voucher accepted.
    pub accepted: u128,
    /// What served requests have cost.
    pub spent: u128,
}

/// Why the payee refuses a voucher.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VoucherRefusal {
    /// The voucher promises more than the escrow holds.
    ExceedsDeposit,
    /// The voucher is for less than one already accepted.
    Behind,
    /// What the channel has spent plus the charge does not fit in a `u128`.
    SpendOverflow,
    /// The voucher does not cover what was spent plus the charge.
    Short,
}

impl Channel {
    /// Accept a voucher for `cumulative` in total and charge `charge` to it.
    pub fn accept(
        &self,
        cumulative: u128,
        charge: u128,
    ) -> std::result::Result<Channel, VoucherRefusal> {
        if cumulative > self.deposit {
            return Err(VoucherRefusal::ExceedsDeposit);
        }
        if cumulative < self.accepted {
            return Err(VoucherRefusal::Behind);
        }
        let spent = self
            .spent
            .checked_add(charge)
            .ok_or(VoucherRefusal::SpendOverflow)?;
        if spent > cumulative {
            return Err(VoucherRefusal::Short);
        }
        Ok(Channel {
            deposit: self.deposit,
            accepted: cumulative,
            spent,
        })
    }
}

/// Milliseconds an escrow expiring at `expires_at_ms` still has at `now_ms`;
/// the payee compares it with its claim margin before accepting a voucher.
/// Saturates: the ledger takes any 64-bit expiry, so an escrow can carry one
/// far outside the clock's range, and its time left must not wrap round.
pub fn time_left_ms(expires_at_ms: i64, now_ms: i64) -> i64 {
    expires_at_ms.saturating_sub(now_ms)
}

#[cfg(test)]
mod accounting_tests {
    use super::*;

    fn open(amount: u128, claimed: u128) -> Position {
        Position {
            amount,
            claimed,
            status: EscrowStatus::Funded,
            expires_at_ms: 1_000,
        }
    }

    #[test]
    fn a_voucher_claim_pays_what_it_adds_and_closes_at_the_full_amount() {
        let p = open(100, 30);
        let step = p.claim_voucher(1_000, 80, 50).unwrap();
        assert_eq!((step.to_payee, step.to_payer, step.claimed), (20, 0, 50));
        assert_eq!(step.status, EscrowStatus::Funded);
        let last = p.claim_voucher(5, 100, 100).unwrap();
        assert_eq!((last.to_payee, last.status), (70, EscrowStatus::Released));
    }

    #[test]
    fn a_voucher_claim_is_refused_in_the_order_the_ledger_checks() {
        let p = open(100, 30);
        assert_eq!(p.claim_voucher(1_001, 80, 50), Err(Refusal::Expired));
        assert_eq!(
            p.claim_voucher(0, 101, 50),
            Err(Refusal::VoucherExceedsEscrow)
        );
        assert_eq!(
            p.claim_voucher(0, 80, 81),
            Err(Refusal::ClaimExceedsVoucher)
        );
        assert_eq!(
            p.claim_voucher(0, 80, 30),
            Err(Refusal::ClaimDoesNotAdvance)
        );
        let closed = Position {
            status: EscrowStatus::Refunded,
            ..p
        };
        assert_eq!(closed.claim_voucher(1_001, 101, 0), Err(Refusal::NotFunded));
    }

    #[test]
    fn a_release_pays_the_rest_and_a_refund_returns_it() {
        let p = open(100, 30);
        let released = p.release(1_000).unwrap();
        assert_eq!((released.to_payee, released.claimed), (70, 100));
        assert_eq!(released.status, EscrowStatus::Released);
        assert_eq!(p.release(1_001), Err(Refusal::Expired));
        assert_eq!(p.refund(1_000, None), Err(Refusal::NotExpired));
        let refunded = p.refund(1_001, None).unwrap();
        assert_eq!(
            (refunded.to_payee, refunded.to_payer, refunded.claimed),
            (0, 70, 30)
        );
        assert_eq!(refunded.status, EscrowStatus::Refunded);
        assert_eq!(open(30, 100).release(0), Err(Refusal::Overdrawn));
    }

    #[test]
    fn a_stream_pays_what_accrued_and_a_close_splits_the_rest() {
        let p = open(100, 30);
        assert_eq!(stream_accrued(10, 1_000, 0, 4_500, 0), 40);
        assert_eq!(stream_accrued(10, 1_000, 0, 4_500, 1_500), 25);
        assert_eq!(stream_accrued(10, 0, 5, 4, 0), 0);
        assert_eq!(p.stream_due(40), 10);
        assert_eq!(p.stream_due(20), 0);
        assert_eq!(p.stream_due(u128::MAX), 70);
        assert_eq!(p.claim_stream(0), Err(Refusal::NothingAccrued));
        assert_eq!(p.claim_stream(71), Err(Refusal::Overdrawn));
        let step = p.claim_stream(70).unwrap();
        assert_eq!((step.claimed, step.status), (100, EscrowStatus::Released));
        let closed = p.refund(0, Some(10)).unwrap();
        assert_eq!(
            (closed.to_payee, closed.to_payer, closed.claimed),
            (10, 60, 40)
        );
        assert_eq!(p.refund(0, Some(71)), Err(Refusal::Overdrawn));
    }

    #[test]
    fn a_closed_escrow_takes_no_step() {
        for status in [
            EscrowStatus::Released,
            EscrowStatus::Refunded,
            EscrowStatus::Expired,
        ] {
            let p = Position {
                status,
                ..open(100, 30)
            };
            assert_eq!(p.claim_voucher(0, 80, 50), Err(Refusal::NotFunded));
            assert_eq!(p.release(0), Err(Refusal::NotFunded));
            assert_eq!(p.claim_stream(10), Err(Refusal::NotFunded));
            assert_eq!(p.refund(2_000, Some(10)), Err(Refusal::NotFunded));
        }
    }

    #[test]
    fn a_channel_accepts_only_vouchers_that_cover_its_spend() {
        let c = Channel {
            deposit: 100,
            accepted: 40,
            spent: 25,
        };
        assert_eq!(c.accept(101, 1), Err(VoucherRefusal::ExceedsDeposit));
        assert_eq!(c.accept(39, 1), Err(VoucherRefusal::Behind));
        assert_eq!(c.accept(40, u128::MAX), Err(VoucherRefusal::SpendOverflow));
        assert_eq!(c.accept(40, 16), Err(VoucherRefusal::Short));
        let next = c.accept(60, 35).unwrap();
        assert_eq!((next.deposit, next.accepted, next.spent), (100, 60, 60));
        assert_eq!(time_left_ms(1_000, 400), 600);
    }

    #[test]
    fn time_left_saturates_at_the_ends_of_the_clock() {
        assert_eq!(time_left_ms(i64::MIN, 1), i64::MIN);
        assert_eq!(time_left_ms(i64::MAX, -1), i64::MAX);
    }
}
