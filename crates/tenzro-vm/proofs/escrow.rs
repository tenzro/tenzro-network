//! Escrow and payment-channel accounting: what an escrow pays never exceeds
//! what was locked in it, the payer gets the rest back exactly once, a closed
//! escrow takes no further step, and the payee's accepted voucher only grows
//! and stays within the deposit.
//!
//! The functions proved are the ones the ledger and the payee's session
//! manager call (`tenzro_settlement::escrow`); the statement of each
//! invariant, and where the model stops short of the production path, is in
//! docs/verification/escrow-accounting.md. No harness has a loop, so none
//! needs an unwinding bound: every one covers all inputs of its types.

use tenzro_settlement::escrow::{
    Channel, EscrowStatus, Position, Refusal, Step, VoucherRefusal, stream_accrued, time_left_ms,
};

fn any_status() -> EscrowStatus {
    match kani::any::<u8>() % 4 {
        0 => EscrowStatus::Funded,
        1 => EscrowStatus::Released,
        2 => EscrowStatus::Refunded,
        _ => EscrowStatus::Expired,
    }
}

/// Any record at all, sound or not.
fn any_position() -> Position {
    Position {
        amount: kani::any(),
        claimed: kani::any(),
        status: any_status(),
        expires_at_ms: kani::any(),
    }
}

/// An escrow record with what has left its vault so far.
#[derive(Clone, Copy)]
struct Books {
    pos: Position,
    paid_payee: u128,
    paid_payer: u128,
}

/// The invariant every reachable record satisfies: the payee was paid exactly
/// what the record says was claimed, never more than the amount; the payer
/// was paid nothing until a refund, and a refund paid out exactly the rest;
/// a released escrow was paid out in full to the payee.
fn sound(b: &Books) -> bool {
    b.pos.claimed <= b.pos.amount
        && b.paid_payee == b.pos.claimed
        && match b.pos.status {
            EscrowStatus::Funded | EscrowStatus::Expired => b.paid_payer == 0,
            EscrowStatus::Released => b.paid_payer == 0 && b.pos.claimed == b.pos.amount,
            EscrowStatus::Refunded => b.paid_payee.checked_add(b.paid_payer) == Some(b.pos.amount),
        }
}

/// Any one of the four transitions, with any arguments.
fn any_step(pos: &Position) -> Result<Step, Refusal> {
    match kani::any::<u8>() % 4 {
        0 => pos.claim_voucher(kani::any(), kani::any(), kani::any()),
        1 => pos.release(kani::any()),
        2 => pos.claim_stream(kani::any()),
        _ => pos.refund(kani::any(), kani::any()),
    }
}

/// Invariants (a), (c), (d), (e) together, inductively: from any sound
/// record, any accepted step leaves a sound record, pays no more than the
/// vault still holds, and pays the payer only by closing the escrow as
/// refunded with nothing left in the vault.
#[kani::proof]
fn every_escrow_step_keeps_the_books() {
    let before = Books {
        pos: any_position(),
        paid_payee: kani::any(),
        paid_payer: kani::any(),
    };
    kani::assume(sound(&before));
    let vault = before.pos.amount - before.paid_payee - before.paid_payer;
    match any_step(&before.pos) {
        Err(refusal) => {
            if before.pos.status != EscrowStatus::Funded {
                assert!(refusal == Refusal::NotFunded);
            }
        }
        Ok(step) => {
            // (e) only a funded escrow moves.
            assert!(before.pos.status == EscrowStatus::Funded);
            // (a) the step pays out of what the vault holds.
            let out = step.to_payee.checked_add(step.to_payer);
            assert!(out.is_some_and(|o| o <= vault));
            let after = Books {
                pos: Position {
                    claimed: step.claimed,
                    status: step.status,
                    ..before.pos
                },
                paid_payee: before.paid_payee + step.to_payee,
                paid_payer: before.paid_payer + step.to_payer,
            };
            assert!(sound(&after));
            assert!(after.paid_payee + after.paid_payer <= after.pos.amount);
            // What is recorded as claimed never goes down.
            assert!(after.pos.claimed >= before.pos.claimed);
            // (c) the payer is paid only by the refund that closes the escrow,
            // and a refund leaves nothing behind.
            if step.to_payer > 0 {
                assert!(step.status == EscrowStatus::Refunded);
            }
            if step.status == EscrowStatus::Refunded {
                assert!(after.paid_payee + after.paid_payer == after.pos.amount);
                assert!(step.to_payer == vault - step.to_payee);
            }
            assert!(step.status != EscrowStatus::Expired);
        }
    }
}

/// (e) A released, refunded or expired escrow refuses every transition,
/// whatever its numbers.
#[kani::proof]
fn a_closed_escrow_takes_no_further_step() {
    let pos = any_position();
    kani::assume(pos.status != EscrowStatus::Funded);
    assert!(any_step(&pos) == Err(Refusal::NotFunded));
}

/// (d) No transition panics or overflows on any record, sound or not, and
/// neither does the stream arithmetic.
#[kani::proof]
fn no_escrow_step_panics_on_any_record() {
    let pos = any_position();
    let _ = any_step(&pos);
    let accrued = stream_accrued(
        kani::any(),
        kani::any(),
        kani::any(),
        kani::any(),
        kani::any(),
    );
    let _ = pos.stream_due(accrued);
}

/// (a), (b) on the ledger: a voucher claim pays exactly what it adds, the
/// claimed total only grows, and it stays within the voucher and the amount.
#[kani::proof]
fn a_voucher_claim_pays_within_the_voucher_and_the_deposit() {
    let pos = any_position();
    kani::assume(pos.claimed <= pos.amount);
    let (now, cumulative, claim): (i64, u128, u128) = kani::any();
    if let Ok(step) = pos.claim_voucher(now, cumulative, claim) {
        assert!(now <= pos.expires_at_ms);
        assert!(step.claimed == claim && claim > pos.claimed);
        assert!(claim <= cumulative && cumulative <= pos.amount);
        assert!(step.to_payee == claim - pos.claimed && step.to_payer == 0);
        assert!((step.status == EscrowStatus::Released) == (claim == pos.amount));
        assert!(step.status == EscrowStatus::Released || step.status == EscrowStatus::Funded);
    }
}

/// (a) A release or a preimage claim pays the payee exactly what is left and
/// closes the escrow; it is refused after expiry.
#[kani::proof]
fn a_release_pays_exactly_the_rest() {
    let pos = any_position();
    kani::assume(pos.claimed <= pos.amount);
    let now: i64 = kani::any();
    if let Ok(step) = pos.release(now) {
        assert!(now <= pos.expires_at_ms);
        assert!(pos.claimed + step.to_payee == pos.amount && step.to_payer == 0);
        assert!(step.claimed == pos.amount && step.status == EscrowStatus::Released);
    }
}

/// (a) Whatever a stream's rate, clock and withheld time, what it owes is
/// within what the escrow holds unclaimed, so a stream claim of it is never
/// overdrawn.
#[kani::proof]
fn a_stream_never_owes_more_than_is_left() {
    let pos = any_position();
    kani::assume(pos.claimed <= pos.amount);
    let due = pos.stream_due(kani::any());
    assert!(due <= pos.amount - pos.claimed);
    match pos.claim_stream(due) {
        Ok(step) => {
            assert!(step.to_payee == due && step.to_payer == 0);
            assert!(step.claimed == pos.claimed + due && step.claimed <= pos.amount);
        }
        Err(refusal) => assert!(refusal != Refusal::Overdrawn),
    }
}

/// (c) A refund pays the payee what a stream accrued and returns exactly the
/// rest to the payer; with the stream's own accrual it is never overdrawn,
/// and without a stream it waits for expiry.
#[kani::proof]
fn a_refund_returns_exactly_the_rest_to_the_payer() {
    let pos = any_position();
    kani::assume(pos.claimed <= pos.amount);
    let now: i64 = kani::any();
    let stream: bool = kani::any();
    let accrued = stream.then(|| pos.stream_due(kani::any()));
    match pos.refund(now, accrued) {
        Ok(step) => {
            assert!(stream || now > pos.expires_at_ms);
            assert!(step.to_payee == accrued.unwrap_or(0));
            assert!(pos.claimed + step.to_payee + step.to_payer == pos.amount);
            assert!(step.claimed == pos.claimed + step.to_payee);
            assert!(step.status == EscrowStatus::Refunded);
        }
        Err(refusal) => assert!(refusal != Refusal::Overdrawn),
    }
}

/// (b) on the payee's side: from any channel whose spend is within its
/// accepted voucher and its voucher within the deposit, an accepted voucher
/// is never lower than the one before, never above the deposit, and covers
/// everything spent including the new charge.
#[kani::proof]
fn an_accepted_voucher_never_goes_back_or_over_the_deposit() {
    let before = Channel {
        deposit: kani::any(),
        accepted: kani::any(),
        spent: kani::any(),
    };
    kani::assume(before.spent <= before.accepted && before.accepted <= before.deposit);
    let (cumulative, charge): (u128, u128) = kani::any();
    match before.accept(cumulative, charge) {
        Ok(after) => {
            assert!(after.deposit == before.deposit);
            assert!(after.accepted == cumulative && after.accepted >= before.accepted);
            assert!(after.accepted <= after.deposit);
            assert!(after.spent == before.spent + charge && after.spent <= after.accepted);
        }
        Err(refusal) => {
            assert!(refusal != VoucherRefusal::ExceedsDeposit || cumulative > before.deposit);
        }
    }
}

/// The two sides agree: what a sound channel claims (its spend, under its
/// accepted voucher) is a claim the ledger accepts while the escrow is funded
/// and unexpired, and it pays exactly the spend not yet claimed.
#[kani::proof]
fn what_a_channel_claims_the_ledger_pays() {
    let channel = Channel {
        deposit: kani::any(),
        accepted: kani::any(),
        spent: kani::any(),
    };
    kani::assume(channel.spent <= channel.accepted && channel.accepted <= channel.deposit);
    let pos = Position {
        amount: channel.deposit,
        claimed: kani::any(),
        status: EscrowStatus::Funded,
        expires_at_ms: kani::any(),
    };
    let now: i64 = kani::any();
    kani::assume(now <= pos.expires_at_ms && channel.spent > pos.claimed);
    let step = pos.claim_voucher(now, channel.accepted, channel.spent);
    assert!(step.is_ok_and(|s| s.to_payee == channel.spent - pos.claimed));
}

/// (d) The payee's time-left check never overflows, and an escrow it reports
/// as having time left under a non-negative margin has not expired.
#[kani::proof]
fn the_time_left_on_an_escrow_never_overflows() {
    let (expires, now, margin): (i64, i64, i64) = kani::any();
    let left = time_left_ms(expires, now);
    if margin >= 0 && left >= margin {
        assert!(expires >= now);
    }
}
