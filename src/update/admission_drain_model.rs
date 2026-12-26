//! Test fixture: an in-memory model of how a host update could stop new work
//! from being admitted, wait for the admitted work to end, and only then
//! change anything (for ADR 0093, proposed).
//!
//! Compiled for tests only, and called by nothing but its own tests.
//! Everything is synthetic: the authority, its trust, the ownerships, the
//! leases, the records, the service manager, the clock and every proof are
//! values in memory that a test makes up. No file, lock, process, service or
//! database is touched, and nothing in enclos is kept out by this.
//!
//! # Model
//!
//! - A [`SyntheticAuthority`] is the one coordinator of a [`Scope`] (a
//!   manager domain and a target). Its state is behind one mutex, the *state
//!   gate*, held for a transition and never while a port is called, a wait is
//!   made or a [`Domain`] is taken. It starts `Open` only on a
//!   [`SyntheticClean::Clean`] for exactly its scope and generation.
//! - [`SyntheticAuthority::try_admit`] registers a counted [`Lease`], or
//!   refuses at once. Registering is where an admission takes effect. A lease
//!   counts until its request and every [`Holding`] registered under it have
//!   ended. A holding that is dropped, and not said to be done, counts for
//!   good: its end is unknown.
//! - [`SyntheticAuthority::try_own_update`] gives the only [`UpdateOwner`],
//!   manager domain first and target second, or [`Refusal::Busy`]. It never
//!   waits.
//! - [`UpdateOwner::begin_close`] is where the close takes effect: an
//!   admission is registered before it and counted, or refused after it.
//!   [`UpdateOwner::publish_closed`] then asks for the two closure records,
//!   and only a matching acknowledgment of both gives `Closed`.
//! - [`UpdateOwner::stop_services`] needs `Closed`. A stop is recorded before
//!   it is asked for, and never asked for twice. None is asked for once the
//!   deadline is reached or the update cancelled. After a call for the closed
//!   closure that did not get through its units, no drain is given until a
//!   later one does.
//! - [`UpdateOwner::drain`] gives a [`Drained`] once no lease is left *and*
//!   every recorded job is seen [`JobObservation::Terminal`], before the
//!   deadline. [`UpdateOwner::run_protected`] needs that proof.
//! - [`UpdateOwner::reopen`] needs that proof too, the jobs still terminal,
//!   and a whole matching [`SyntheticReopening`]. Nothing else leads back to
//!   `Open`.
//! - An unclear publication, or a lost owner after the close, leaves
//!   `RecoveryRequired`. [`UpdateOwner::recover`] leads from there to
//!   `Closed`, never to `Open`, and only for a whole matching
//!   [`SyntheticReconstitution`]. With an unknown transaction or a lost
//!   authority there is no way on.
//!
//! # What this does not establish
//!
//! It shows how the model behaves in the orders and under the faults its
//! tests inject, and nothing about a real host:
//!
//! - **The proofs are made up.** [`SyntheticClean`],
//!   [`SyntheticReconstitution`], [`SyntheticReopening`], [`Ack`] and
//!   [`JobObservation`] are said by a test. Where a real one would come from,
//!   and whether one can, is open.
//! - **No exclusion between processes**, no durability, no detection of a
//!   replayed or removed record. A mutex in one process stands for the
//!   authority, and a poisoned one for an unreadable state.
//! - **Participation is assumed** to be complete and honest. An older enclos,
//!   a direct service manager command or another home takes no lease here.
//! - **An effect is checked just before it runs, not during it.** An owner or
//!   authority lost in between, or a job that restarts after it was seen
//!   terminal, is not caught until the next check.
//! - **The deadline bounds the model**: a port must return. A real port that
//!   blocks is not interrupted, and wakes are a port here, not a real wait.
//!   The deadline is looked at between two stops, not during one, and does
//!   not cover the publication or the reopening.
//! - **Not tested**: a crash or a lost authority during a reopening, and a
//!   state lock that an update and a shutdown really share. The one in the
//!   tests is touched by a single thread and shows nothing of a lock order.
//! - Republishing a record that recovery finds missing, starting services
//!   while closed, and restoring from copies are not modeled.
//!
//! # Before anything like it is integrated
//!
//! - an enforceable enrollment and bootstrap, a trusted target and its parent
//!   folders, and a stable topology;
//! - a real authority for the records that cannot be rolled back, with its
//!   whole transition table;
//! - every writer and database user accounted for, their handles covered for
//!   as long as they are open, and older or foreign ones refused;
//! - a complete inventory of the user's service manager, with activations and
//!   restarts controlled, and the end of a process and its descendants known;
//! - a child's authority bound to its invocation, and revocable;
//! - the lock order traced through the real call graph
//!   ([`crate::service::writer_lock`] lists what is known of it);
//! - pinned handles used by every adapter that has an effect;
//! - independent functional and Security review, and native evidence from a
//!   disposable machine.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard};

const MAX_LEASES: usize = 4;
const MAX_HOLDINGS: usize = 4;
const MAX_JOBS: usize = 4;
/// How often one drain looks at the state, whatever its clock says.
const MAX_LOOKS: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Scope {
    manager: &'static str,
    target: &'static str,
}

/// One period between two closures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Generation(u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Transaction(&'static str);

/// The whole identity of a closure. Two are the same only when all of it is
/// equal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Closure {
    scope: Scope,
    generation: Generation,
    transaction: Transaction,
}

/// What a caller believes it asks to be admitted to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Request {
    scope: Scope,
    generation: Generation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Open(Generation),
    /// New work is refused. No record is known to exist.
    Closing(Generation, Transaction),
    /// Both records are acknowledged. Says nothing about the drain.
    Closed(Generation, Transaction),
    /// `None`: whose closure this is, if any, is unknown.
    RecoveryRequired(Generation, Option<Transaction>),
}

/// The records of a closure, in the order they are published.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Record {
    Intent,
    Mark,
}

/// What was asked of a port and may have been done.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Attempt {
    Publish(Record),
    Stop(&'static str),
}

/// Every refusal but [`Refusal::Indeterminate`] means the refused call asked
/// for no record and no effect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refusal {
    Busy,
    /// The authority is lost, or its state cannot be read.
    AuthorityUnknown,
    WrongScope,
    WrongGeneration,
    WrongTransaction,
    /// Nobody knows which transaction to recover.
    TransactionUnknown,
    NotOpen,
    NotClosing,
    NotClosed,
    NothingToRecover,
    NotOwner,
    AtCapacity,
    CounterExhausted,
    StopsNotRequested,
    ProofNotCurrent,
    LeaseOutstanding,
    JobUnsettled,
    EvidenceIncomplete,
    /// The deadline was reached before the call asked for anything.
    Deadline,
    /// As [`Refusal::Deadline`], for a cancellation.
    Cancelled,
    Indeterminate(Attempt),
}

/// A made-up statement that no closure is in force. A fake: nothing real is
/// read or checked to make one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SyntheticClean {
    Clean(Scope, Generation),
    Absent,
    Unknown,
}

/// A made-up account of what a lost owner left behind. A fake, as
/// [`SyntheticClean`] is. `false` is anything short of proven.
#[derive(Debug, Clone, Copy)]
struct SyntheticReconstitution {
    closure: Closure,
    intent_durable: bool,
    mark_durable: bool,
    /// Every surviving lease and holding is in the registry.
    leases_accounted: bool,
    /// Every stop that may have been asked for is in the registry.
    jobs_accounted: bool,
}

/// A made-up account of how a transaction ended. A fake, as
/// [`SyntheticClean`] is. `false` is anything short of proven.
#[derive(Debug, Clone, Copy)]
struct SyntheticReopening {
    closure: Closure,
    /// It ended, and nothing of it will be rolled back.
    terminal_no_rollback: bool,
    records_reconciled: bool,
    /// Of the generation after the closed one.
    clean: SyntheticClean,
}

/// What the port answers when asked for a record. Only [`Ack::Durable`] with
/// the same record and closure says it is there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ack {
    Durable(Record, Closure),
    /// Reported a failure, maybe after the record was written.
    Failed,
    Lost,
}

/// None of these says the service stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StopReply {
    Accepted,
    Failed,
    Lost,
}

/// What the port finds of a stop asked for earlier. Only
/// [`JobObservation::Terminal`] settles it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JobObservation {
    /// The job, the unit and its processes ended, and no restart is pending.
    Terminal,
    Running,
    PendingRestart,
    UntrackedDescendant,
    Unknown,
}

trait ClosurePort {
    fn publish(&mut self, record: Record, closure: Closure) -> Ack;
}

/// The fake service manager and the fake clock. Every call must return.
trait SupervisionPort {
    fn request_stop(&mut self, unit: &'static str) -> StopReply;
    fn observe(&mut self, unit: &'static str) -> JobObservation;
    fn now(&mut self) -> u64;
    fn cancelled(&mut self) -> bool;
    /// Returns on any wake. A wake says to look again, and nothing else.
    fn wait(&mut self);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Job {
    unit: &'static str,
    /// `None`: asked for, or about to be, with no answer recorded.
    reply: Option<StopReply>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Undrained {
    Refused(Refusal),
    Deadline,
    Cancelled,
    TooManyLooks,
}

/// Why there is no [`Drained`], and what was last seen. The closure stands,
/// and each of `jobs` may have stopped its service. With
/// [`Undrained::Refused`] before a first look, `jobs` is empty because
/// nothing was seen, not because nothing was asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
struct DrainRefusal {
    why: Undrained,
    leases: Option<usize>,
    jobs: Vec<(Job, JobObservation)>,
}

/// A manager or a target that one owner at a time may have. A fake, not a
/// lock another process would see.
#[derive(Debug, Clone)]
struct Domain {
    name: &'static str,
    slot: Arc<Mutex<Slot>>,
}

#[derive(Debug, Default)]
struct Slot {
    holder: Option<u64>,
    given: u64,
}

impl Domain {
    fn new(name: &'static str) -> Domain {
        Domain {
            name,
            slot: Arc::default(),
        }
    }

    /// `None` when it is held, or when that cannot be told.
    fn try_take(&self) -> Option<DomainToken> {
        let mut slot = self.slot.lock().ok()?;
        if slot.holder.is_some() {
            return None;
        }
        let id = slot.given.checked_add(1)?;
        slot.given = id;
        slot.holder = Some(id);
        Some(DomainToken {
            domain: self.clone(),
            id,
        })
    }

    fn evict(&self) {
        if let Ok(mut slot) = self.slot.lock() {
            slot.holder = None;
        }
    }
}

/// Not `Clone`.
#[derive(Debug)]
struct DomainToken {
    domain: Domain,
    id: u64,
}

impl Drop for DomainToken {
    fn drop(&mut self) {
        if let Ok(mut slot) = self.domain.slot.lock() {
            // After a crash the domain may be another owner's.
            if slot.holder == Some(self.id) {
                slot.holder = None;
            }
        }
    }
}

/// Names one lease. Neither part alone does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LeaseKey {
    id: u64,
    generation: Generation,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct LeaseEntry {
    generation: Generation,
    request_running: bool,
    holdings: BTreeSet<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct State {
    scope: Scope,
    /// Once lost, never regained here.
    trusted: bool,
    phase: Phase,
    owner: Option<u64>,
    leases: BTreeMap<u64, LeaseEntry>,
    jobs: Vec<Job>,
    /// Every stop of the closure was asked for, not only some.
    stops_requested: bool,
    /// The one [`Drained`] that still counts.
    drained: Option<u64>,
    last_id: u64,
}

impl State {
    /// Unique among leases, holdings, owners and proofs, across generations.
    fn fresh_id(&mut self) -> Result<u64, Refusal> {
        self.last_id = self
            .last_id
            .checked_add(1)
            .ok_or(Refusal::CounterExhausted)?;
        Ok(self.last_id)
    }

    fn check_trusted(&self) -> Result<(), Refusal> {
        if self.trusted {
            Ok(())
        } else {
            Err(Refusal::AuthorityUnknown)
        }
    }

    fn check_owner(&self, id: u64) -> Result<(), Refusal> {
        self.check_trusted()?;
        if self.owner == Some(id) {
            Ok(())
        } else {
            Err(Refusal::NotOwner)
        }
    }

    fn check_epoch(
        &self,
        scope: Scope,
        held: Generation,
        asked: Generation,
    ) -> Result<(), Refusal> {
        if scope != self.scope {
            Err(Refusal::WrongScope)
        } else if asked != held {
            Err(Refusal::WrongGeneration)
        } else {
            Ok(())
        }
    }

    fn check_closure(
        &self,
        generation: Generation,
        transaction: Transaction,
        asked: &Closure,
    ) -> Result<(), Refusal> {
        self.check_epoch(asked.scope, generation, asked.generation)?;
        if asked.transaction == transaction {
            Ok(())
        } else {
            Err(Refusal::WrongTransaction)
        }
    }

    /// That `owner` has the update, and `closure` is the closed one.
    fn check_closed(&self, owner: u64, closure: &Closure) -> Result<(), Refusal> {
        self.check_owner(owner)?;
        match self.phase {
            Phase::Closed(generation, transaction) => {
                self.check_closure(generation, transaction, closure)
            }
            _ => Err(Refusal::NotClosed),
        }
    }

    /// Nobody answers for a closure any more. An open state stays open.
    fn lose_owner(&mut self) {
        self.owner = None;
        self.drained = None;
        if let Phase::Closing(generation, transaction) | Phase::Closed(generation, transaction) =
            self.phase
        {
            self.phase = Phase::RecoveryRequired(generation, Some(transaction));
        }
    }

    /// Removes the lease if nothing of it is left. Whether it did.
    fn remove_if_over(&mut self, id: u64) -> bool {
        let over = self
            .leases
            .get(&id)
            .is_some_and(|lease| !lease.request_running && lease.holdings.is_empty());
        over && self.leases.remove(&id).is_some()
    }
}

/// Clones are handles on the same authority.
#[derive(Debug, Clone)]
struct SyntheticAuthority {
    gate: Arc<Mutex<State>>,
    manager: Domain,
    target: Domain,
}

impl SyntheticAuthority {
    fn start(
        manager: &Domain,
        target: &Domain,
        generation: Generation,
        proof: SyntheticClean,
    ) -> SyntheticAuthority {
        let scope = Scope {
            manager: manager.name,
            target: target.name,
        };
        let phase = if proof == SyntheticClean::Clean(scope, generation) {
            Phase::Open(generation)
        } else {
            Phase::RecoveryRequired(generation, None)
        };
        SyntheticAuthority {
            gate: Arc::new(Mutex::new(State {
                scope,
                trusted: true,
                phase,
                owner: None,
                leases: BTreeMap::new(),
                jobs: Vec::new(),
                stops_requested: false,
                drained: None,
                last_id: 0,
            })),
            manager: manager.clone(),
            target: target.clone(),
        }
    }

    /// A panic while the gate was held may have left half a transition.
    fn gate(&self) -> Result<MutexGuard<'_, State>, Refusal> {
        self.gate.lock().map_err(|_| Refusal::AuthorityUnknown)
    }

    fn try_admit(&self, request: &Request) -> Result<Lease, Refusal> {
        let mut state = self.gate()?;
        state.check_trusted()?;
        let Phase::Open(generation) = state.phase else {
            return Err(Refusal::NotOpen);
        };
        state.check_epoch(request.scope, generation, request.generation)?;
        if state.leases.len() >= MAX_LEASES {
            return Err(Refusal::AtCapacity);
        }
        let id = state.fresh_id()?;
        state.leases.insert(
            id,
            LeaseEntry {
                generation,
                request_running: true,
                holdings: BTreeSet::new(),
            },
        );
        Ok(Lease {
            authority: self.clone(),
            key: LeaseKey { id, generation },
        })
    }

    fn try_own_update(&self) -> Result<UpdateOwner, Refusal> {
        let manager = self.manager.try_take().ok_or(Refusal::Busy)?;
        let target = self.target.try_take().ok_or(Refusal::Busy)?;
        let mut state = self.gate()?;
        state.check_trusted()?;
        if state.owner.is_some() {
            return Err(Refusal::Busy);
        }
        let id = state.fresh_id()?;
        state.owner = Some(id);
        Ok(UpdateOwner {
            authority: self.clone(),
            id,
            _target: target,
            _manager: manager,
        })
    }

    /// Whether this was the last of the lease. Ending it again, or with a key
    /// of another generation, changes nothing.
    fn end_request(&self, key: LeaseKey) -> bool {
        self.end(key, |lease| lease.request_running = false)
    }

    /// As [`SyntheticAuthority::end_request`], for one holding.
    fn end_holding(&self, key: LeaseKey, holding: u64) -> bool {
        self.end(key, |lease| {
            lease.holdings.remove(&holding);
        })
    }

    fn end(&self, key: LeaseKey, part: impl FnOnce(&mut LeaseEntry)) -> bool {
        // An unreadable registry keeps its leases.
        let Ok(mut state) = self.gate() else {
            return false;
        };
        match state.leases.get_mut(&key.id) {
            Some(lease) if lease.generation == key.generation => part(lease),
            _ => return false,
        }
        state.remove_if_over(key.id)
    }

    /// The supervisor's process ends. Whatever it admitted, asked for or
    /// published stands.
    fn crash_supervisor(&self) {
        if let Ok(mut state) = self.gate() {
            if state.owner.is_none() {
                return;
            }
            state.lose_owner();
        }
        self.target.evict();
        self.manager.evict();
    }

    /// The authority itself can no longer be believed.
    fn lose_authority(&self) {
        if let Ok(mut state) = self.gate() {
            state.trusted = false;
            state.lose_owner();
            if let Phase::Open(generation) = state.phase {
                state.phase = Phase::RecoveryRequired(generation, None);
            }
        }
    }
}

/// One admitted piece of work. Not `Clone`; dropping it ends the request,
/// and its holdings go on counting.
#[derive(Debug)]
struct Lease {
    authority: SyntheticAuthority,
    key: LeaseKey,
}

impl Lease {
    /// Counts a handle, task or child, before it touches anything. Refused
    /// once the close took effect: that would be new work.
    fn register_holding(&self) -> Result<Holding, Refusal> {
        let mut state = self.authority.gate()?;
        state.check_trusted()?;
        if state.phase != Phase::Open(self.key.generation) {
            return Err(Refusal::NotOpen);
        }
        let held = state
            .leases
            .get(&self.key.id)
            .map_or(MAX_HOLDINGS, |lease| lease.holdings.len());
        if held >= MAX_HOLDINGS {
            return Err(Refusal::AtCapacity);
        }
        let id = state.fresh_id()?;
        if let Some(lease) = state.leases.get_mut(&self.key.id) {
            lease.holdings.insert(id);
        }
        Ok(Holding {
            authority: self.authority.clone(),
            lease: self.key,
            id,
        })
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        self.authority.end_request(self.key);
    }
}

/// Something a lease keeps in use after its request, perhaps in a child.
/// Not `Clone`. Dropping it is not an end: only [`Holding::done`] is.
#[derive(Debug)]
struct Holding {
    authority: SyntheticAuthority,
    lease: LeaseKey,
    id: u64,
}

impl Holding {
    /// It is positively over. Whether that was the last of its lease.
    fn done(self) -> bool {
        self.authority.end_holding(self.lease, self.id)
    }
}

/// That one drain found nothing left, for one closure. Not `Clone`, and
/// current only until the next drain, stop, lost owner or reopening.
#[derive(Debug)]
struct Drained {
    closure: Closure,
    id: u64,
}

/// The one supervisor of an update, until dropped. Not `Clone`.
#[derive(Debug)]
struct UpdateOwner {
    authority: SyntheticAuthority,
    id: u64,
    // Dropped in this order: the inner ownership first.
    _target: DomainToken,
    _manager: DomainToken,
}

impl Drop for UpdateOwner {
    fn drop(&mut self) {
        if let Ok(mut state) = self.authority.gate()
            && state.owner == Some(self.id)
        {
            state.lose_owner();
        }
    }
}

impl UpdateOwner {
    /// Refuses new work from here on, and gives how many leases were admitted
    /// before. Waits for none of them.
    fn begin_close(&mut self, closure: &Closure) -> Result<usize, Refusal> {
        let mut state = self.authority.gate()?;
        state.check_owner(self.id)?;
        let Phase::Open(generation) = state.phase else {
            return Err(Refusal::NotOpen);
        };
        state.check_epoch(closure.scope, generation, closure.generation)?;
        state.phase = Phase::Closing(generation, closure.transaction);
        Ok(state.leases.len())
    }

    fn publish_closed(
        &mut self,
        closure: &Closure,
        port: &mut impl ClosurePort,
    ) -> Result<(), Refusal> {
        {
            let state = self.authority.gate()?;
            state.check_owner(self.id)?;
            let Phase::Closing(generation, transaction) = state.phase else {
                return Err(Refusal::NotClosing);
            };
            state.check_closure(generation, transaction, closure)?;
        }
        for record in [Record::Intent, Record::Mark] {
            let ack = port.publish(record, *closure);
            // From here on the record may exist, whatever goes wrong.
            let unclear = Refusal::Indeterminate(Attempt::Publish(record));
            let mut state = self.authority.gate().map_err(|_| unclear)?;
            if state.check_owner(self.id).is_err() {
                return Err(unclear);
            }
            if ack != Ack::Durable(record, *closure) {
                state.phase =
                    Phase::RecoveryRequired(closure.generation, Some(closure.transaction));
                return Err(unclear);
            }
            if record == Record::Mark {
                state.phase = Phase::Closed(closure.generation, closure.transaction);
            }
        }
        Ok(())
    }

    /// Asks each unit to stop that was not asked before, while there is time
    /// and nobody cancelled. What was asked for stays recorded, so a later
    /// call goes on with the rest. That `units` is all of them, and that the
    /// drain gets the same `deadline`, is the caller's word.
    fn stop_services(
        &mut self,
        closure: &Closure,
        units: &[&'static str],
        port: &mut impl SupervisionPort,
        deadline: u64,
    ) -> Result<(), Refusal> {
        {
            let mut state = self.authority.gate()?;
            state.check_closed(self.id, closure)?;
            state.drained = None;
            // Until this call is through, also when an earlier one was.
            state.stops_requested = false;
            let new = units
                .iter()
                .filter(|unit| state.jobs.iter().all(|job| job.unit != **unit))
                .collect::<BTreeSet<_>>();
            if state.jobs.len() + new.len() > MAX_JOBS {
                return Err(Refusal::AtCapacity);
            }
        }
        let mut asked = None;
        for unit in units.iter().copied() {
            // Also the look after the stop before this one.
            in_time(port, deadline).map_err(|why| unless_asked(why, asked))?;
            {
                let mut state = self.still_closed(closure, asked)?;
                if state.jobs.iter().any(|job| job.unit == unit) {
                    continue;
                }
                state.jobs.push(Job { unit, reply: None });
            }
            let reply = port.request_stop(unit);
            asked = Some(unit);
            let mut state = self.still_closed(closure, asked)?;
            if let Some(job) = state.jobs.iter_mut().find(|job| job.unit == unit) {
                job.reply = Some(reply);
            }
        }
        // The last answer may have come too late as well.
        in_time(port, deadline).map_err(|why| unless_asked(why, asked))?;
        self.still_closed(closure, asked)?.stops_requested = true;
        Ok(())
    }

    /// The gate, with `closure` still closed.
    fn still_closed(
        &self,
        closure: &Closure,
        asked: Option<&'static str>,
    ) -> Result<MutexGuard<'_, State>, Refusal> {
        let gate = self.authority.gate().and_then(|state| {
            state.check_closed(self.id, closure)?;
            Ok(state)
        });
        gate.map_err(|why| unless_asked(why, asked))
    }

    /// Looks until nothing is left or `deadline` is reached. Ends any earlier
    /// proof, asks for no stop, and takes no lease away.
    fn drain(
        &mut self,
        closure: &Closure,
        port: &mut impl SupervisionPort,
        deadline: u64,
    ) -> Result<Drained, DrainRefusal> {
        let mut leases = None;
        let mut seen = Vec::new();
        let mut why = Undrained::TooManyLooks;
        for _ in 0..MAX_LOOKS {
            match self.look(closure, port, deadline, &mut leases, &mut seen) {
                Ok(Some(drained)) => return Ok(drained),
                Ok(None) => port.wait(),
                Err(ended) => {
                    why = ended;
                    break;
                }
            }
        }
        Err(DrainRefusal {
            why,
            leases,
            jobs: seen,
        })
    }

    /// One look of [`UpdateOwner::drain`]. `None` when something is left and
    /// there is time.
    fn look(
        &self,
        closure: &Closure,
        port: &mut impl SupervisionPort,
        deadline: u64,
        leases: &mut Option<usize>,
        seen: &mut Vec<(Job, JobObservation)>,
    ) -> Result<Option<Drained>, Undrained> {
        let jobs = {
            let mut state = self.authority.gate().map_err(Undrained::Refused)?;
            state
                .check_closed(self.id, closure)
                .map_err(Undrained::Refused)?;
            state.drained = None;
            if !state.stops_requested {
                return Err(Undrained::Refused(Refusal::StopsNotRequested));
            }
            state.jobs.clone()
        };
        *seen = observe(jobs, port);
        // After the observations, so that slow ones count.
        let cancelled = port.cancelled();
        let expired = port.now() >= deadline;

        let mut state = self.authority.gate().map_err(Undrained::Refused)?;
        *leases = Some(state.leases.len());
        state
            .check_closed(self.id, closure)
            .map_err(Undrained::Refused)?;
        if cancelled {
            Err(Undrained::Cancelled)
        } else if expired {
            Err(Undrained::Deadline)
        } else if state.leases.is_empty() && all_terminal(seen) {
            let id = state.fresh_id().map_err(Undrained::Refused)?;
            state.drained = Some(id);
            Ok(Some(Drained {
                closure: *closure,
                id,
            }))
        } else {
            Ok(None)
        }
    }

    /// Runs `effect`, which stands for a copy or an install, on a current
    /// proof only.
    fn run_protected(&mut self, drained: &Drained, effect: impl FnOnce()) -> Result<(), Refusal> {
        {
            let state = self.authority.gate()?;
            state.check_closed(self.id, &drained.closure)?;
            if state.drained != Some(drained.id) {
                return Err(Refusal::ProofNotCurrent);
            }
        }
        effect();
        Ok(())
    }

    /// From `RecoveryRequired` to `Closed`. Leases and jobs go on counting.
    fn recover(&mut self, evidence: &SyntheticReconstitution) -> Result<(), Refusal> {
        let mut state = self.authority.gate()?;
        state.check_owner(self.id)?;
        let Phase::RecoveryRequired(generation, transaction) = state.phase else {
            return Err(Refusal::NothingToRecover);
        };
        let transaction = transaction.ok_or(Refusal::TransactionUnknown)?;
        state.check_closure(generation, transaction, &evidence.closure)?;
        let whole = evidence.intent_durable
            && evidence.mark_durable
            && evidence.leases_accounted
            && evidence.jobs_accounted;
        if !whole {
            return Err(Refusal::EvidenceIncomplete);
        }
        state.phase = Phase::Closed(generation, transaction);
        Ok(())
    }

    /// The only way back to `Open`, in the next generation. Uses up the
    /// proof: after a refusal the closure stands and must be drained again.
    fn reopen(
        &mut self,
        drained: Drained,
        evidence: &SyntheticReopening,
        port: &mut impl SupervisionPort,
    ) -> Result<Generation, Refusal> {
        let closure = drained.closure;
        let jobs = {
            let mut state = self.authority.gate()?;
            state.check_closed(self.id, &closure)?;
            if state.drained != Some(drained.id) {
                return Err(Refusal::ProofNotCurrent);
            }
            state.drained = None;
            state.jobs.clone()
        };
        // A unit may have been started again since the drain.
        let seen = observe(jobs, port);

        let mut state = self.authority.gate()?;
        state.check_closed(self.id, &closure)?;
        state.check_closed(self.id, &evidence.closure)?;
        if !all_terminal(&seen) {
            return Err(Refusal::JobUnsettled);
        }
        if !state.leases.is_empty() {
            return Err(Refusal::LeaseOutstanding);
        }
        let next = closure
            .generation
            .0
            .checked_add(1)
            .map(Generation)
            .ok_or(Refusal::CounterExhausted)?;
        let whole = evidence.terminal_no_rollback
            && evidence.records_reconciled
            && evidence.clean == SyntheticClean::Clean(state.scope, next);
        if !whole {
            return Err(Refusal::EvidenceIncomplete);
        }
        state.jobs.clear();
        state.stops_requested = false;
        state.phase = Phase::Open(next);
        Ok(next)
    }
}

/// Never called with the gate held. The clock is read last, so that a slow
/// answer before it counts.
fn in_time(port: &mut impl SupervisionPort, deadline: u64) -> Result<(), Refusal> {
    if port.cancelled() {
        Err(Refusal::Cancelled)
    } else if port.now() >= deadline {
        Err(Refusal::Deadline)
    } else {
        Ok(())
    }
}

/// Once a stop was `asked` for, no refusal hides it.
fn unless_asked(why: Refusal, asked: Option<&'static str>) -> Refusal {
    asked.map_or(why, |unit| Refusal::Indeterminate(Attempt::Stop(unit)))
}

/// Never called with the gate held.
fn observe(jobs: Vec<Job>, port: &mut impl SupervisionPort) -> Vec<(Job, JobObservation)> {
    jobs.into_iter()
        .map(|job| (job, port.observe(job.unit)))
        .collect()
}

fn all_terminal(seen: &[(Job, JobObservation)]) -> bool {
    seen.iter()
        .all(|(_, found)| *found == JobObservation::Terminal)
}

mod tests {
    use std::collections::VecDeque;
    use std::sync::Barrier;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::thread;

    use super::*;

    const SCOPE: Scope = Scope {
        manager: "manager",
        target: "target",
    };
    const FIRST: Generation = Generation(1);
    const SECOND: Generation = Generation(2);
    const REQUEST: Request = Request {
        scope: SCOPE,
        generation: FIRST,
    };
    const CLOSURE: Closure = Closure {
        scope: SCOPE,
        generation: FIRST,
        transaction: Transaction("transaction-1"),
    };
    const CLOSED: Phase = Phase::Closed(FIRST, CLOSURE.transaction);
    const RECOVERY: Phase = Phase::RecoveryRequired(FIRST, Some(CLOSURE.transaction));
    const RECONSTITUTED: SyntheticReconstitution = SyntheticReconstitution {
        closure: CLOSURE,
        intent_durable: true,
        mark_durable: true,
        leases_accounted: true,
        jobs_accounted: true,
    };
    const REOPENING: SyntheticReopening = SyntheticReopening {
        closure: CLOSURE,
        terminal_no_rollback: true,
        records_reconciled: true,
        clean: SyntheticClean::Clean(SCOPE, SECOND),
    };
    const UNITS: [&str; 2] = ["bridge", "agent"];
    const TOO_MANY_UNITS: [&str; MAX_JOBS + 1] = ["a", "b", "c", "d", "e"];
    const DEADLINE: u64 = 100;
    /// Of a later call, after `DEADLINE` was reached.
    const NEXT_DEADLINE: u64 = 200;
    const UNSETTLED: [JobObservation; 4] = [
        JobObservation::Running,
        JobObservation::PendingRestart,
        JobObservation::UntrackedDescendant,
        JobObservation::Unknown,
    ];

    /// `CLOSURE` with one part changed, and the refusal that names it.
    const MISMATCHES: [(Closure, Refusal); 3] = [
        (
            Closure {
                scope: Scope {
                    manager: "manager",
                    target: "other-target",
                },
                ..CLOSURE
            },
            Refusal::WrongScope,
        ),
        (
            Closure {
                generation: SECOND,
                ..CLOSURE
            },
            Refusal::WrongGeneration,
        ),
        (
            Closure {
                transaction: Transaction("transaction-2"),
                ..CLOSURE
            },
            Refusal::WrongTransaction,
        ),
    ];

    /// What a port was asked, in order.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Event {
        Publish(Record),
        Stop(&'static str),
        Snapshot,
        Install,
    }

    /// Something that goes on elsewhere while the supervisor is in a port.
    #[derive(Debug)]
    enum Meanwhile {
        /// A wake with nothing behind it.
        Nothing,
        Ends(Lease),
        Done(Holding),
        Job(&'static str, JobObservation),
        /// The clock reaches `DEADLINE`.
        Late,
        Cancel,
        Crash,
        AuthorityLost,
    }

    /// The fake records, service manager and clock. Every call fails the
    /// test when the gate is held around it.
    struct FakeHost {
        authority: SyntheticAuthority,
        log: Vec<Event>,
        /// Answers this once for this record.
        ack: Option<(Record, Ack)>,
        reply: StopReply,
        /// [`JobObservation::Terminal`] for a unit not in it.
        found: BTreeMap<&'static str, JobObservation>,
        /// Happens once, during this event.
        during: Option<(Event, Meanwhile)>,
        /// One for each wait; when none is left, the deadline comes.
        waits: VecDeque<Meanwhile>,
        waited: usize,
        now: u64,
        observing_takes: u64,
        cancelled: bool,
    }

    impl FakeHost {
        fn new(authority: &SyntheticAuthority) -> FakeHost {
            FakeHost {
                authority: authority.clone(),
                log: Vec::new(),
                ack: None,
                reply: StopReply::Accepted,
                found: BTreeMap::new(),
                during: None,
                waits: VecDeque::new(),
                waited: 0,
                now: 0,
                observing_takes: 0,
                cancelled: false,
            }
        }

        fn assert_gate_free(&self) {
            assert!(self.authority.gate.try_lock().is_ok());
        }

        fn record(&mut self, event: Event) {
            self.assert_gate_free();
            self.log.push(event);
            if let Some((_, meanwhile)) = self.during.take_if(|(at, _)| *at == event) {
                self.happen(meanwhile);
            }
        }

        fn happen(&mut self, meanwhile: Meanwhile) {
            match meanwhile {
                Meanwhile::Nothing => {}
                Meanwhile::Ends(lease) => drop(lease),
                Meanwhile::Done(holding) => {
                    holding.done();
                }
                Meanwhile::Job(unit, found) => {
                    self.found.insert(unit, found);
                }
                Meanwhile::Late => self.now = DEADLINE,
                Meanwhile::Cancel => self.cancelled = true,
                Meanwhile::Crash => self.authority.crash_supervisor(),
                Meanwhile::AuthorityLost => self.authority.lose_authority(),
            }
        }

        fn stops(&self) -> usize {
            self.log
                .iter()
                .filter(|event| matches!(event, Event::Stop(_)))
                .count()
        }
    }

    impl ClosurePort for FakeHost {
        fn publish(&mut self, record: Record, closure: Closure) -> Ack {
            self.record(Event::Publish(record));
            match self.ack.take_if(|(at, _)| *at == record) {
                Some((_, ack)) => ack,
                None => Ack::Durable(record, closure),
            }
        }
    }

    impl SupervisionPort for FakeHost {
        fn request_stop(&mut self, unit: &'static str) -> StopReply {
            self.record(Event::Stop(unit));
            self.reply
        }

        fn observe(&mut self, unit: &'static str) -> JobObservation {
            self.assert_gate_free();
            self.now += self.observing_takes;
            self.found
                .get(unit)
                .copied()
                .unwrap_or(JobObservation::Terminal)
        }

        fn now(&mut self) -> u64 {
            self.assert_gate_free();
            self.now
        }

        fn cancelled(&mut self) -> bool {
            self.assert_gate_free();
            self.cancelled
        }

        fn wait(&mut self) {
            self.assert_gate_free();
            self.waited += 1;
            match self.waits.pop_front() {
                Some(meanwhile) => {
                    self.now += 1;
                    self.happen(meanwhile);
                }
                None => self.now = DEADLINE,
            }
        }
    }

    fn open_authority() -> SyntheticAuthority {
        SyntheticAuthority::start(
            &Domain::new(SCOPE.manager),
            &Domain::new(SCOPE.target),
            FIRST,
            SyntheticClean::Clean(SCOPE, FIRST),
        )
    }

    fn snapshot(authority: &SyntheticAuthority) -> State {
        authority.gate().unwrap().clone()
    }

    fn phase(authority: &SyntheticAuthority) -> Phase {
        snapshot(authority).phase
    }

    fn admit(authority: &SyntheticAuthority) -> Lease {
        authority.try_admit(&REQUEST).unwrap()
    }

    /// `CLOSURE` closed, with both records acknowledged.
    fn close(authority: &SyntheticAuthority, host: &mut FakeHost) -> UpdateOwner {
        let mut owner = authority.try_own_update().unwrap();
        owner.begin_close(&CLOSURE).unwrap();
        owner.publish_closed(&CLOSURE, host).unwrap();
        assert_eq!(phase(authority), CLOSED);
        owner
    }

    /// As [`close`], with every stop asked for.
    fn close_and_stop(authority: &SyntheticAuthority, host: &mut FakeHost) -> UpdateOwner {
        let mut owner = close(authority, host);
        owner
            .stop_services(&CLOSURE, &UNITS, host, DEADLINE)
            .unwrap();
        owner
    }

    /// That the closure stands and nothing goes on from it, with the time and
    /// the leave for it: the stops are what is missing.
    fn assert_stops_missing(
        authority: &SyntheticAuthority,
        owner: &mut UpdateOwner,
        host: &mut FakeHost,
    ) {
        host.cancelled = false;
        let state = snapshot(authority);
        assert_eq!(state.phase, CLOSED);
        assert!(!state.stops_requested);
        assert_eq!(state.drained, None);
        assert_eq!(authority.try_admit(&REQUEST).unwrap_err(), Refusal::NotOpen);
        assert_eq!(
            owner.drain(&CLOSURE, host, NEXT_DEADLINE).unwrap_err().why,
            Undrained::Refused(Refusal::StopsNotRequested)
        );
    }

    /// That nothing is admitted, stopped, drained or closed again.
    fn assert_shut(authority: &SyntheticAuthority, owner: &mut UpdateOwner, host: &mut FakeHost) {
        let before = snapshot(authority);
        let log = host.log.clone();
        assert!(authority.try_admit(&REQUEST).is_err());
        assert!(owner.begin_close(&CLOSURE).is_err());
        assert!(owner.publish_closed(&CLOSURE, host).is_err());
        assert!(
            owner
                .stop_services(&CLOSURE, &UNITS, host, DEADLINE)
                .is_err()
        );
        assert!(owner.drain(&CLOSURE, host, DEADLINE).is_err());
        assert_eq!(snapshot(authority), before);
        assert_eq!(host.log, log);
    }

    /// Only compiles while `$type` is not `Clone`: with `Clone`, both
    /// implementations apply and `_` is ambiguous.
    macro_rules! assert_not_clone {
        ($type:ty) => {{
            trait UnlessClone<Marker> {
                fn holds() {}
            }
            struct IsClone;
            impl<T: ?Sized> UnlessClone<()> for T {}
            impl<T: ?Sized + Clone> UnlessClone<IsClone> for T {}
            <$type as UnlessClone<_>>::holds();
        }};
    }

    #[test]
    fn leases_holdings_ownerships_and_drain_proofs_are_not_clone() {
        assert_not_clone!(Lease);
        assert_not_clone!(Holding);
        assert_not_clone!(DomainToken);
        assert_not_clone!(UpdateOwner);
        assert_not_clone!(Drained);
    }

    #[test]
    fn a_whole_transaction_keeps_its_order_and_opens_the_next_generation() {
        let authority = open_authority();
        let mut host = FakeHost::new(&authority);
        let mut owner = close_and_stop(&authority, &mut host);
        let drained = owner.drain(&CLOSURE, &mut host, DEADLINE).unwrap();
        for effect in [Event::Snapshot, Event::Install] {
            owner
                .run_protected(&drained, || host.log.push(effect))
                .unwrap();
        }
        assert_eq!(
            host.log,
            [
                Event::Publish(Record::Intent),
                Event::Publish(Record::Mark),
                Event::Stop("bridge"),
                Event::Stop("agent"),
                Event::Snapshot,
                Event::Install,
            ]
        );
        assert_eq!(authority.try_admit(&REQUEST).unwrap_err(), Refusal::NotOpen);
        assert_eq!(owner.reopen(drained, &REOPENING, &mut host), Ok(SECOND));
        drop(owner);

        assert_eq!(
            authority.try_admit(&REQUEST).unwrap_err(),
            Refusal::WrongGeneration
        );
        authority
            .try_admit(&Request {
                generation: SECOND,
                ..REQUEST
            })
            .unwrap();
    }

    #[test]
    fn only_a_clean_proof_of_this_scope_and_generation_opens() {
        let other_scope = MISMATCHES[0].0.scope;
        for proof in [
            SyntheticClean::Absent,
            SyntheticClean::Unknown,
            SyntheticClean::Clean(other_scope, FIRST),
            SyntheticClean::Clean(SCOPE, Generation(0)),
            SyntheticClean::Clean(SCOPE, SECOND),
        ] {
            let authority = SyntheticAuthority::start(
                &Domain::new(SCOPE.manager),
                &Domain::new(SCOPE.target),
                FIRST,
                proof,
            );
            assert_eq!(phase(&authority), Phase::RecoveryRequired(FIRST, None));
            let mut host = FakeHost::new(&authority);
            let mut owner = authority.try_own_update().unwrap();
            assert_shut(&authority, &mut owner, &mut host);
            // Whose closure it is, if any, is unknown: no evidence fits.
            assert_eq!(
                owner.recover(&RECONSTITUTED),
                Err(Refusal::TransactionUnknown)
            );
            assert_eq!(host.log, []);
        }
    }

    #[test]
    fn an_admission_needs_the_exact_scope_and_generation() {
        let authority = open_authority();
        let before = snapshot(&authority);
        for (request, why) in [
            (
                Request {
                    scope: Scope {
                        manager: "other-manager",
                        ..SCOPE
                    },
                    ..REQUEST
                },
                Refusal::WrongScope,
            ),
            (
                Request {
                    scope: MISMATCHES[0].0.scope,
                    ..REQUEST
                },
                Refusal::WrongScope,
            ),
            (
                Request {
                    generation: Generation(0),
                    ..REQUEST
                },
                Refusal::WrongGeneration,
            ),
            (
                Request {
                    generation: SECOND,
                    ..REQUEST
                },
                Refusal::WrongGeneration,
            ),
        ] {
            assert_eq!(authority.try_admit(&request).unwrap_err(), why);
        }
        assert_eq!(snapshot(&authority), before);
    }

    #[test]
    fn full_registries_and_a_used_up_counter_refuse() {
        let authority = open_authority();
        let mut leases: Vec<_> = (0..MAX_LEASES).map(|_| admit(&authority)).collect();
        assert_eq!(
            authority.try_admit(&REQUEST).unwrap_err(),
            Refusal::AtCapacity
        );
        let holdings: Vec<_> = (0..MAX_HOLDINGS)
            .map(|_| leases[0].register_holding().unwrap())
            .collect();
        assert_eq!(
            leases[0].register_holding().unwrap_err(),
            Refusal::AtCapacity
        );
        assert_eq!(holdings.len(), MAX_HOLDINGS);
        leases.pop();
        admit(&authority);

        authority.gate().unwrap().last_id = u64::MAX;
        let before = snapshot(&authority);
        assert_eq!(
            authority.try_admit(&REQUEST).unwrap_err(),
            Refusal::CounterExhausted
        );
        assert_eq!(
            leases[1].register_holding().unwrap_err(),
            Refusal::CounterExhausted
        );
        assert_eq!(
            authority.try_own_update().unwrap_err(),
            Refusal::CounterExhausted
        );
        assert_eq!(snapshot(&authority), before);

        // More units than the model follows: none of them is asked to stop.
        let authority = open_authority();
        let mut host = FakeHost::new(&authority);
        let mut owner = close(&authority, &mut host);
        assert_eq!(
            owner.stop_services(&CLOSURE, &TOO_MANY_UNITS, &mut host, DEADLINE),
            Err(Refusal::AtCapacity)
        );
        assert_eq!(host.stops(), 0);
        // No proof can be numbered, so there is none.
        owner
            .stop_services(&CLOSURE, &UNITS, &mut host, DEADLINE)
            .unwrap();
        authority.gate().unwrap().last_id = u64::MAX;
        assert_eq!(
            owner.drain(&CLOSURE, &mut host, DEADLINE).unwrap_err().why,
            Undrained::Refused(Refusal::CounterExhausted)
        );
    }

    #[test]
    fn an_admission_before_the_close_is_counted_and_blocks_the_drain() {
        let authority = open_authority();
        let mut owner = authority.try_own_update().unwrap();
        let admitted = Barrier::new(2);
        let (lease, counted) = thread::scope(|scope| {
            let service = scope.spawn(|| {
                let lease = authority.try_admit(&REQUEST);
                admitted.wait();
                lease
            });
            let closer = scope.spawn(|| {
                admitted.wait();
                owner.begin_close(&CLOSURE)
            });
            (service.join().unwrap(), closer.join().unwrap())
        });
        let lease = lease.unwrap();
        assert_eq!(counted, Ok(1));

        let mut host = FakeHost::new(&authority);
        owner.publish_closed(&CLOSURE, &mut host).unwrap();
        owner
            .stop_services(&CLOSURE, &UNITS, &mut host, DEADLINE)
            .unwrap();
        let refusal = owner.drain(&CLOSURE, &mut host, DEADLINE).unwrap_err();
        assert_eq!(refusal.why, Undrained::Deadline);
        assert_eq!(refusal.leases, Some(1));

        drop(lease);
        host.now = 0;
        owner.drain(&CLOSURE, &mut host, DEADLINE).unwrap();
    }

    #[test]
    fn an_admission_after_the_close_is_refused_before_its_work() {
        let authority = open_authority();
        let mut owner = authority.try_own_update().unwrap();
        let closed = Barrier::new(2);
        let touched = AtomicUsize::new(0);
        let (counted, refused) = thread::scope(|scope| {
            let closer = scope.spawn(|| {
                let counted = owner.begin_close(&CLOSURE);
                closed.wait();
                counted
            });
            let service = scope.spawn(|| {
                closed.wait();
                authority.try_admit(&REQUEST).inspect(|_| {
                    touched.fetch_add(1, Ordering::SeqCst);
                })
            });
            (closer.join().unwrap(), service.join().unwrap())
        });
        assert_eq!(counted, Ok(0));
        assert_eq!(refused.unwrap_err(), Refusal::NotOpen);
        assert_eq!(touched.load(Ordering::SeqCst), 0);
        assert!(snapshot(&authority).leases.is_empty());
    }

    /// The order is left to the scheduler; what is asserted holds in each.
    #[test]
    fn a_close_among_admissions_counts_exactly_those_that_were_given() {
        let authority = open_authority();
        let mut owner = authority.try_own_update().unwrap();
        let start = Barrier::new(MAX_LEASES + 1);
        let (counted, results) = thread::scope(|scope| {
            let services: Vec<_> = (0..MAX_LEASES)
                .map(|_| {
                    scope.spawn(|| {
                        start.wait();
                        authority.try_admit(&REQUEST)
                    })
                })
                .collect();
            start.wait();
            let counted = owner.begin_close(&CLOSURE).unwrap();
            let results: Vec<_> = services
                .into_iter()
                .map(|service| service.join().unwrap())
                .collect();
            (counted, results)
        });
        assert_eq!(results.iter().filter(|it| it.is_ok()).count(), counted);
        assert_eq!(snapshot(&authority).leases.len(), counted);
        for refused in results.iter().filter_map(|it| it.as_ref().err()) {
            assert_eq!(*refused, Refusal::NotOpen);
        }
    }

    #[test]
    fn one_of_several_updaters_owns_the_update_and_the_others_are_busy() {
        const UPDATERS: usize = 3;
        let authority = open_authority();
        let start = Barrier::new(UPDATERS);
        let results: Vec<_> = thread::scope(|scope| {
            let updaters: Vec<_> = (0..UPDATERS)
                .map(|_| {
                    scope.spawn(|| {
                        start.wait();
                        authority.try_own_update()
                    })
                })
                .collect();
            updaters
                .into_iter()
                .map(|updater| updater.join().unwrap())
                .collect()
        });
        let (owners, busy): (Vec<_>, Vec<_>) = results.into_iter().partition(Result::is_ok);
        assert_eq!(owners.len(), 1);
        assert!(busy.iter().all(|it| matches!(it, Err(Refusal::Busy))));
        // Being busy closed nothing.
        assert_eq!(phase(&authority), Phase::Open(FIRST));

        drop(owners);
        let mut owner = authority.try_own_update().unwrap();
        owner.begin_close(&CLOSURE).unwrap();
        assert_eq!(owner.begin_close(&CLOSURE), Err(Refusal::NotOpen));
    }

    #[test]
    fn targets_of_one_manager_exclude_each_other_and_a_busy_target_frees_the_manager() {
        let start = |manager: &Domain, target: &Domain| {
            let scope = Scope {
                manager: manager.name,
                target: target.name,
            };
            SyntheticAuthority::start(manager, target, FIRST, SyntheticClean::Clean(scope, FIRST))
        };
        let manager = Domain::new("manager");
        let other_manager = Domain::new("other-manager");
        let target = Domain::new("target");
        let one = start(&manager, &target);
        let two = start(&manager, &Domain::new("other-target"));
        let shared = start(&other_manager, &target);
        let beside = start(&other_manager, &Domain::new("third-target"));

        let owner = one.try_own_update().unwrap();
        assert_eq!(two.try_own_update().unwrap_err(), Refusal::Busy);
        assert_eq!(shared.try_own_update().unwrap_err(), Refusal::Busy);
        assert_eq!(phase(&shared), Phase::Open(FIRST));
        // The refusal above gave `other_manager` back.
        drop(beside.try_own_update().unwrap());
        drop(owner);
        two.try_own_update().unwrap();
    }

    #[test]
    fn a_close_needs_the_exact_scope_and_generation_and_asks_for_nothing_otherwise() {
        let authority = open_authority();
        let mut host = FakeHost::new(&authority);
        let mut owner = authority.try_own_update().unwrap();
        for (closure, why) in &MISMATCHES[..2] {
            assert_eq!(owner.begin_close(closure), Err(*why));
        }
        assert_eq!(phase(&authority), Phase::Open(FIRST));
        owner.begin_close(&CLOSURE).unwrap();
        for (closure, why) in &MISMATCHES {
            assert_eq!(owner.publish_closed(closure, &mut host), Err(*why));
        }
        assert_eq!(host.log, []);
        owner.publish_closed(&CLOSURE, &mut host).unwrap();
        let log = host.log.clone();
        for (closure, why) in &MISMATCHES {
            assert_eq!(
                owner.stop_services(closure, &UNITS, &mut host, DEADLINE),
                Err(*why)
            );
            assert_eq!(
                owner.drain(closure, &mut host, DEADLINE).unwrap_err().why,
                Undrained::Refused(*why)
            );
        }
        assert_eq!(host.log, log);
    }

    #[test]
    fn nothing_is_stopped_or_drained_before_both_acknowledgments() {
        let authority = open_authority();
        let mut host = FakeHost::new(&authority);
        let mut owner = authority.try_own_update().unwrap();
        for _ in 0..2 {
            assert_eq!(
                owner.stop_services(&CLOSURE, &UNITS, &mut host, DEADLINE),
                Err(Refusal::NotClosed)
            );
            assert_eq!(
                owner.drain(&CLOSURE, &mut host, DEADLINE).unwrap_err().why,
                Undrained::Refused(Refusal::NotClosed)
            );
            // The second time round, with admissions refused but no record.
            let _ = owner.begin_close(&CLOSURE);
        }
        assert_eq!(host.log, []);
        owner.publish_closed(&CLOSURE, &mut host).unwrap();
        // Closed is not drained: with no stop asked for, no job is known.
        assert_eq!(
            owner.drain(&CLOSURE, &mut host, DEADLINE).unwrap_err().why,
            Undrained::Refused(Refusal::StopsNotRequested)
        );
    }

    #[test]
    fn an_unclear_acknowledgment_stops_nothing_and_stays_closed() {
        for (at, record) in [Record::Intent, Record::Mark].into_iter().enumerate() {
            let other_record = [Record::Mark, Record::Intent][at];
            let mut acks = vec![Ack::Failed, Ack::Lost, Ack::Durable(other_record, CLOSURE)];
            acks.extend(MISMATCHES.map(|(closure, _)| Ack::Durable(record, closure)));
            for ack in acks {
                for crashes in [false, true] {
                    let authority = open_authority();
                    let mut host = FakeHost::new(&authority);
                    host.ack = Some((record, ack));
                    let mut owner = authority.try_own_update().unwrap();
                    owner.begin_close(&CLOSURE).unwrap();
                    assert_eq!(
                        owner.publish_closed(&CLOSURE, &mut host),
                        Err(Refusal::Indeterminate(Attempt::Publish(record)))
                    );
                    if crashes {
                        drop(owner);
                        owner = authority.try_own_update().unwrap();
                    }
                    assert_eq!(phase(&authority), RECOVERY);
                    assert_shut(&authority, &mut owner, &mut host);
                    // Nothing was asked for after the unclear answer.
                    assert_eq!(host.log.len(), at + 1);
                    assert_eq!(host.log[at], Event::Publish(record));
                }
            }
        }
    }

    #[test]
    fn recovery_needs_the_whole_matching_account_and_only_closes() {
        let authority = open_authority();
        let mut host = FakeHost::new(&authority);
        let lease = admit(&authority);
        let mut owner = close_and_stop(&authority, &mut host);
        assert_eq!(
            owner.recover(&RECONSTITUTED),
            Err(Refusal::NothingToRecover)
        );
        drop(owner);
        let mut owner = authority.try_own_update().unwrap();
        for (closure, why) in MISMATCHES {
            assert_eq!(
                owner.recover(&SyntheticReconstitution {
                    closure,
                    ..RECONSTITUTED
                }),
                Err(why)
            );
        }
        for missing in [
            SyntheticReconstitution {
                intent_durable: false,
                ..RECONSTITUTED
            },
            SyntheticReconstitution {
                mark_durable: false,
                ..RECONSTITUTED
            },
            SyntheticReconstitution {
                leases_accounted: false,
                ..RECONSTITUTED
            },
            SyntheticReconstitution {
                jobs_accounted: false,
                ..RECONSTITUTED
            },
        ] {
            assert_eq!(owner.recover(&missing), Err(Refusal::EvidenceIncomplete));
        }
        assert_eq!(phase(&authority), RECOVERY);

        owner.recover(&RECONSTITUTED).unwrap();
        assert_eq!(phase(&authority), CLOSED);
        assert_eq!(authority.try_admit(&REQUEST).unwrap_err(), Refusal::NotOpen);
        // The lease from before the crash still counts.
        assert_eq!(
            owner
                .drain(&CLOSURE, &mut host, DEADLINE)
                .unwrap_err()
                .leases,
            Some(1)
        );
        drop(lease);
    }

    #[test]
    fn a_drain_ends_with_the_last_lease_and_not_with_a_wake() {
        let authority = open_authority();
        let mut host = FakeHost::new(&authority);
        let (first, last) = (admit(&authority), admit(&authority));
        let mut owner = close_and_stop(&authority, &mut host);
        host.waits.extend([
            Meanwhile::Nothing,
            Meanwhile::Ends(first),
            Meanwhile::Nothing,
            Meanwhile::Ends(last),
        ]);
        let drained = owner.drain(&CLOSURE, &mut host, DEADLINE).unwrap();
        assert_eq!(host.waited, 4);
        assert_eq!(drained.closure, CLOSURE);
    }

    #[test]
    fn what_a_request_leaves_open_counts_until_it_is_done() {
        let authority = open_authority();
        let mut host = FakeHost::new(&authority);
        // Stands for a lock that both an update and a shutdown may want.
        let state_lock = Mutex::new(0);
        let lease = admit(&authority);
        let handle = lease.register_holding().unwrap();
        let task = lease.register_holding().unwrap();
        let child = lease.register_holding().unwrap();
        let mut owner = close_and_stop(&authority, &mut host);
        assert_eq!(lease.register_holding().unwrap_err(), Refusal::NotOpen);

        // The service writes its own end while the owner has the update.
        *state_lock.try_lock().unwrap() += 1;
        drop(lease);
        assert!(!handle.done());
        host.waits
            .extend([Meanwhile::Done(task), Meanwhile::Nothing]);
        let refusal = owner.drain(&CLOSURE, &mut host, DEADLINE).unwrap_err();
        assert_eq!(refusal.why, Undrained::Deadline);
        assert_eq!(refusal.leases, Some(1));

        assert!(child.done());
        host.now = 0;
        owner.drain(&CLOSURE, &mut host, DEADLINE).unwrap();
    }

    #[test]
    fn a_child_of_unknown_end_blocks_for_good_also_after_a_crash() {
        let authority = open_authority();
        let mut host = FakeHost::new(&authority);
        let lease = admit(&authority);
        drop(lease.register_holding().unwrap());
        drop(lease);
        let mut owner = close_and_stop(&authority, &mut host);
        for _ in 0..2 {
            host.now = 0;
            let refusal = owner.drain(&CLOSURE, &mut host, DEADLINE).unwrap_err();
            assert_eq!(refusal.leases, Some(1));
            drop(owner);
            owner = authority.try_own_update().unwrap();
            owner.recover(&RECONSTITUTED).unwrap();
        }
    }

    #[test]
    fn an_unsettled_job_blocks_with_no_lease_left_and_is_not_stopped_again() {
        for reply in [StopReply::Accepted, StopReply::Failed, StopReply::Lost] {
            for found in UNSETTLED {
                let authority = open_authority();
                let mut host = FakeHost::new(&authority);
                host.reply = reply;
                host.found.insert("agent", found);
                let mut owner = close_and_stop(&authority, &mut host);
                let job = |unit| Job {
                    unit,
                    reply: Some(reply),
                };
                for _ in 0..2 {
                    host.now = 0;
                    assert_eq!(
                        owner.drain(&CLOSURE, &mut host, DEADLINE).unwrap_err(),
                        DrainRefusal {
                            why: Undrained::Deadline,
                            leases: Some(0),
                            jobs: vec![
                                (job("bridge"), JobObservation::Terminal),
                                (job("agent"), found),
                            ],
                        }
                    );
                    host.now = 0;
                    owner
                        .stop_services(&CLOSURE, &UNITS, &mut host, DEADLINE)
                        .unwrap();
                }
                assert_eq!(host.stops(), UNITS.len());
                assert_eq!(phase(&authority), CLOSED);

                host.now = 0;
                host.waits
                    .push_back(Meanwhile::Job("agent", JobObservation::Terminal));
                owner.drain(&CLOSURE, &mut host, DEADLINE).unwrap();
            }
        }
    }

    #[test]
    fn a_reached_deadline_gives_no_proof_even_when_nothing_is_left() {
        let authority = open_authority();
        let mut host = FakeHost::new(&authority);
        let mut owner = close_and_stop(&authority, &mut host);
        host.now = DEADLINE;
        let refusal = owner.drain(&CLOSURE, &mut host, DEADLINE).unwrap_err();
        assert_eq!(refusal.why, Undrained::Deadline);
        assert_eq!(refusal.leases, Some(0));

        // In time when asked, too late when the answers are in.
        host.now = 0;
        host.observing_takes = DEADLINE;
        let refusal = owner.drain(&CLOSURE, &mut host, DEADLINE).unwrap_err();
        assert_eq!(refusal.why, Undrained::Deadline);
        assert_eq!(host.waited, 0);
    }

    #[test]
    fn a_failed_drain_ends_the_proof_before_it() {
        for deadline in [true, false] {
            let authority = open_authority();
            let mut host = FakeHost::new(&authority);
            let mut owner = close_and_stop(&authority, &mut host);
            let earlier = owner.drain(&CLOSURE, &mut host, DEADLINE).unwrap();
            host.found.insert("bridge", JobObservation::PendingRestart);
            if !deadline {
                host.waits.push_back(Meanwhile::Cancel);
            }
            assert_eq!(
                owner.drain(&CLOSURE, &mut host, DEADLINE).unwrap_err().why,
                if deadline {
                    Undrained::Deadline
                } else {
                    Undrained::Cancelled
                }
            );

            // Ending afterwards does not bring it back.
            host.found.clear();
            let log = host.log.clone();
            assert_eq!(
                owner.run_protected(&earlier, || host.log.push(Event::Install)),
                Err(Refusal::ProofNotCurrent)
            );
            assert_eq!(
                owner.reopen(earlier, &REOPENING, &mut host),
                Err(Refusal::ProofNotCurrent)
            );
            assert_eq!(host.log, log);
            assert_eq!(phase(&authority), CLOSED);
        }
    }

    #[test]
    fn a_drain_is_bounded_when_the_clock_does_not_reach_the_deadline() {
        let authority = open_authority();
        let mut host = FakeHost::new(&authority);
        let _lease = admit(&authority);
        let mut owner = close_and_stop(&authority, &mut host);
        host.waits.extend((0..DEADLINE).map(|_| Meanwhile::Nothing));
        let refusal = owner.drain(&CLOSURE, &mut host, DEADLINE).unwrap_err();
        assert_eq!(refusal.why, Undrained::TooManyLooks);
        assert_eq!(refusal.leases, Some(1));
        assert_eq!(host.waited, MAX_LOOKS);
    }

    #[test]
    fn a_crash_before_the_close_leaves_it_open_and_the_leases_counted() {
        let authority = open_authority();
        let _lease = admit(&authority);
        let mut stale = authority.try_own_update().unwrap();
        authority.crash_supervisor();
        assert_eq!(phase(&authority), Phase::Open(FIRST));
        assert_eq!(stale.begin_close(&CLOSURE), Err(Refusal::NotOwner));
        let mut owner = authority.try_own_update().unwrap();
        // The stale owner takes neither the update nor its domains along.
        drop(stale);
        assert_eq!(authority.try_own_update().unwrap_err(), Refusal::Busy);
        assert_eq!(owner.begin_close(&CLOSURE), Ok(1));
    }

    #[test]
    fn an_owner_or_authority_lost_while_publishing_leaves_it_closed() {
        for record in [Record::Intent, Record::Mark] {
            for meanwhile in [Meanwhile::Crash, Meanwhile::AuthorityLost] {
                let authority = open_authority();
                let mut host = FakeHost::new(&authority);
                host.during = Some((Event::Publish(record), meanwhile));
                let mut owner = authority.try_own_update().unwrap();
                owner.begin_close(&CLOSURE).unwrap();
                // Acknowledged, but to nobody who may still act on it.
                assert_eq!(
                    owner.publish_closed(&CLOSURE, &mut host),
                    Err(Refusal::Indeterminate(Attempt::Publish(record)))
                );
                assert_eq!(phase(&authority), RECOVERY);
                assert_shut(&authority, &mut owner, &mut host);
                assert_eq!(host.stops(), 0);
            }
        }
    }

    #[test]
    fn a_crash_between_stops_repeats_none_and_drains_only_with_all_of_them() {
        let authority = open_authority();
        let mut host = FakeHost::new(&authority);
        let mut stale = close(&authority, &mut host);
        host.during = Some((Event::Stop("bridge"), Meanwhile::Crash));
        assert_eq!(
            stale.stop_services(&CLOSURE, &UNITS, &mut host, DEADLINE),
            Err(Refusal::Indeterminate(Attempt::Stop("bridge")))
        );
        assert_eq!(phase(&authority), RECOVERY);

        let mut owner = authority.try_own_update().unwrap();
        owner.recover(&RECONSTITUTED).unwrap();
        assert_eq!(
            owner.drain(&CLOSURE, &mut host, DEADLINE).unwrap_err().why,
            Undrained::Refused(Refusal::StopsNotRequested)
        );
        assert_eq!(
            stale.stop_services(&CLOSURE, &UNITS, &mut host, DEADLINE),
            Err(Refusal::NotOwner)
        );
        owner
            .stop_services(&CLOSURE, &UNITS, &mut host, DEADLINE)
            .unwrap();
        assert_eq!(host.log[2..], [Event::Stop("bridge"), Event::Stop("agent")]);
        // No answer to the first stop was recorded; seeing it over is enough.
        assert_eq!(snapshot(&authority).jobs[0].reply, None);
        owner.drain(&CLOSURE, &mut host, DEADLINE).unwrap();
    }

    #[test]
    fn a_crash_while_stopping_more_units_undoes_that_all_were_asked() {
        let more = ["bridge", "agent", "helper", "timer"];
        let authority = open_authority();
        let mut host = FakeHost::new(&authority);
        let mut stale = close_and_stop(&authority, &mut host);
        host.during = Some((Event::Stop("helper"), Meanwhile::Crash));
        assert_eq!(
            stale.stop_services(&CLOSURE, &more, &mut host, DEADLINE),
            Err(Refusal::Indeterminate(Attempt::Stop("helper")))
        );
        let mut owner = authority.try_own_update().unwrap();
        owner.recover(&RECONSTITUTED).unwrap();
        // "timer" was never asked, though the first call was through.
        assert_eq!(
            owner.drain(&CLOSURE, &mut host, DEADLINE).unwrap_err().why,
            Undrained::Refused(Refusal::StopsNotRequested)
        );
        owner
            .stop_services(&CLOSURE, &more, &mut host, DEADLINE)
            .unwrap();
        assert_eq!(host.stops(), more.len());
        owner.drain(&CLOSURE, &mut host, DEADLINE).unwrap();
    }

    #[test]
    fn a_stop_that_is_late_or_cancelled_from_the_start_asks_no_unit() {
        for (meanwhile, why) in [
            (Meanwhile::Late, Refusal::Deadline),
            (Meanwhile::Cancel, Refusal::Cancelled),
        ] {
            let authority = open_authority();
            let mut host = FakeHost::new(&authority);
            let mut owner = close(&authority, &mut host);
            host.happen(meanwhile);
            // No unit to ask is no way around it.
            for units in [&UNITS[..], &[]] {
                assert_eq!(
                    owner.stop_services(&CLOSURE, units, &mut host, DEADLINE),
                    Err(why)
                );
            }
            assert_eq!(host.stops(), 0);
            assert_eq!(snapshot(&authority).jobs, []);
            assert_stops_missing(&authority, &mut owner, &mut host);

            owner
                .stop_services(&CLOSURE, &UNITS, &mut host, NEXT_DEADLINE)
                .unwrap();
            assert_eq!(host.log[2..], UNITS.map(Event::Stop));
            owner.drain(&CLOSURE, &mut host, NEXT_DEADLINE).unwrap();
        }
    }

    #[test]
    fn a_deadline_or_cancellation_during_a_stop_asks_no_further_unit() {
        for (at, unit) in UNITS.into_iter().enumerate() {
            for meanwhile in [Meanwhile::Late, Meanwhile::Cancel] {
                let authority = open_authority();
                let mut host = FakeHost::new(&authority);
                let mut owner = close(&authority, &mut host);
                host.during = Some((Event::Stop(unit), meanwhile));
                assert_eq!(
                    owner.stop_services(&CLOSURE, &UNITS, &mut host, DEADLINE),
                    Err(Refusal::Indeterminate(Attempt::Stop(unit)))
                );
                // What was asked for is kept, with its answer.
                let asked = &UNITS[..=at];
                assert_eq!(host.stops(), asked.len());
                let jobs: Vec<_> = asked
                    .iter()
                    .map(|unit| Job {
                        unit,
                        reply: Some(StopReply::Accepted),
                    })
                    .collect();
                assert_eq!(snapshot(&authority).jobs, jobs);
                // Not even when the last answer was the late one.
                assert_stops_missing(&authority, &mut owner, &mut host);

                // A later call asks only the units that are left.
                owner
                    .stop_services(&CLOSURE, &UNITS, &mut host, NEXT_DEADLINE)
                    .unwrap();
                assert_eq!(host.log[2..], UNITS.map(Event::Stop));
                owner.drain(&CLOSURE, &mut host, NEXT_DEADLINE).unwrap();
            }
        }
    }

    #[test]
    fn a_refused_stop_of_more_units_ends_the_proof_before_it() {
        let more = &["bridge", "agent", "helper", "timer"][..];
        let during = Some(Event::Stop("helper"));
        let unclear = Refusal::Indeterminate(Attempt::Stop("helper"));
        for (units, during, meanwhile, why) in [
            (more, None, Meanwhile::Late, Refusal::Deadline),
            (more, None, Meanwhile::Cancel, Refusal::Cancelled),
            (more, during, Meanwhile::Late, unclear),
            (more, during, Meanwhile::Cancel, unclear),
            (
                &TOO_MANY_UNITS[..],
                None,
                Meanwhile::Nothing,
                Refusal::AtCapacity,
            ),
        ] {
            let authority = open_authority();
            let mut host = FakeHost::new(&authority);
            let mut owner = close_and_stop(&authority, &mut host);
            let earlier = owner.drain(&CLOSURE, &mut host, DEADLINE).unwrap();
            match during {
                Some(event) => host.during = Some((event, meanwhile)),
                None => host.happen(meanwhile),
            }
            assert_eq!(
                owner.stop_services(&CLOSURE, units, &mut host, DEADLINE),
                Err(why)
            );
            assert_eq!(
                host.stops(),
                UNITS.len() + usize::from(during.is_some()),
                "{why:?}"
            );
            assert_eq!(
                owner.run_protected(&earlier, || host.log.push(Event::Install)),
                Err(Refusal::ProofNotCurrent)
            );
            assert!(!host.log.contains(&Event::Install));
            assert_stops_missing(&authority, &mut owner, &mut host);
            assert_eq!(
                owner.reopen(earlier, &REOPENING, &mut host),
                Err(Refusal::ProofNotCurrent)
            );
            assert_eq!(phase(&authority), CLOSED);
        }
    }

    #[test]
    fn a_crash_while_or_after_draining_leaves_no_usable_proof() {
        let authority = open_authority();
        let mut host = FakeHost::new(&authority);
        let lease = admit(&authority);
        let mut stale = close_and_stop(&authority, &mut host);
        host.waits.push_back(Meanwhile::Crash);
        let refusal = stale.drain(&CLOSURE, &mut host, DEADLINE).unwrap_err();
        assert_eq!(refusal.why, Undrained::Refused(Refusal::NotOwner));
        // What was seen before the crash is still told.
        assert_eq!(refusal.leases, Some(1));
        assert_eq!(refusal.jobs.len(), UNITS.len());
        drop(lease);
        assert_eq!(phase(&authority), RECOVERY);

        let mut owner = authority.try_own_update().unwrap();
        owner.recover(&RECONSTITUTED).unwrap();
        let drained = owner.drain(&CLOSURE, &mut host, DEADLINE).unwrap();
        // Another owner's proof is of no use to the stale one.
        assert_eq!(
            stale.run_protected(&drained, || host.log.push(Event::Install)),
            Err(Refusal::NotOwner)
        );
        authority.crash_supervisor();
        let mut next = authority.try_own_update().unwrap();
        assert_eq!(
            next.run_protected(&drained, || host.log.push(Event::Install)),
            Err(Refusal::NotClosed)
        );
        next.recover(&RECONSTITUTED).unwrap();
        assert_eq!(
            next.run_protected(&drained, || host.log.push(Event::Install)),
            Err(Refusal::ProofNotCurrent)
        );
        assert_eq!(
            next.reopen(drained, &REOPENING, &mut host),
            Err(Refusal::ProofNotCurrent)
        );
        assert!(!host.log.contains(&Event::Install));
        assert_eq!(phase(&authority), CLOSED);
    }

    #[test]
    fn a_lost_authority_refuses_everyone_from_every_phase() {
        type Reach = fn(&SyntheticAuthority, &mut FakeHost) -> UpdateOwner;
        let reach: [(Reach, Phase); 3] = [
            (
                |authority, _| authority.try_own_update().unwrap(),
                Phase::RecoveryRequired(FIRST, None),
            ),
            (
                |authority, _| {
                    let mut owner = authority.try_own_update().unwrap();
                    owner.begin_close(&CLOSURE).unwrap();
                    owner
                },
                RECOVERY,
            ),
            (close_and_stop, RECOVERY),
        ];
        for (reach, left) in reach {
            let authority = open_authority();
            let mut host = FakeHost::new(&authority);
            let lease = admit(&authority);
            let mut owner = reach(&authority, &mut host);
            authority.lose_authority();
            assert_eq!(phase(&authority), left);
            assert_shut(&authority, &mut owner, &mut host);
            for refused in [
                authority.try_admit(&REQUEST).unwrap_err(),
                lease.register_holding().unwrap_err(),
                owner.recover(&RECONSTITUTED).unwrap_err(),
            ] {
                assert_eq!(refused, Refusal::AuthorityUnknown);
            }
            drop(owner);
            assert_eq!(
                authority.try_own_update().unwrap_err(),
                Refusal::AuthorityUnknown
            );
        }
    }

    #[test]
    fn an_unreadable_state_refuses_everyone() {
        let authority = open_authority();
        let mut host = FakeHost::new(&authority);
        let lease = admit(&authority);
        let key = lease.key;
        let mut owner = close_and_stop(&authority, &mut host);
        let drained = Drained {
            closure: CLOSURE,
            id: 0,
        };
        let panicked = thread::scope(|scope| {
            scope
                .spawn(|| {
                    let _gate = authority.gate.lock().unwrap();
                    panic!("a transition fails halfway, on purpose");
                })
                .join()
                .is_err()
        });
        assert!(panicked);

        let unknown = Refusal::AuthorityUnknown;
        assert_eq!(authority.try_admit(&REQUEST).unwrap_err(), unknown);
        assert_eq!(lease.register_holding().unwrap_err(), unknown);
        assert!(!authority.end_request(key));
        assert_eq!(owner.begin_close(&CLOSURE), Err(unknown));
        assert_eq!(
            owner.stop_services(&CLOSURE, &UNITS, &mut host, DEADLINE),
            Err(unknown)
        );
        assert_eq!(
            owner.drain(&CLOSURE, &mut host, DEADLINE).unwrap_err().why,
            Undrained::Refused(unknown)
        );
        assert_eq!(
            owner.run_protected(&drained, || host.log.push(Event::Install)),
            Err(unknown)
        );
        assert_eq!(owner.recover(&RECONSTITUTED), Err(unknown));
        assert_eq!(owner.reopen(drained, &REOPENING, &mut host), Err(unknown));
        assert_eq!(host.stops(), UNITS.len());
        assert!(!host.log.contains(&Event::Install));
        drop(owner);
        assert_eq!(authority.try_own_update().unwrap_err(), unknown);
    }

    #[test]
    fn a_reopening_needs_every_part_of_its_evidence() {
        let authority = open_authority();
        let mut host = FakeHost::new(&authority);
        let mut owner = close_and_stop(&authority, &mut host);
        let mut cases = vec![
            (
                SyntheticReopening {
                    terminal_no_rollback: false,
                    ..REOPENING
                },
                Refusal::EvidenceIncomplete,
            ),
            (
                SyntheticReopening {
                    records_reconciled: false,
                    ..REOPENING
                },
                Refusal::EvidenceIncomplete,
            ),
        ];
        cases.extend(
            [
                SyntheticClean::Absent,
                SyntheticClean::Unknown,
                SyntheticClean::Clean(MISMATCHES[0].0.scope, SECOND),
                // The closed generation, and one that was never next.
                SyntheticClean::Clean(SCOPE, FIRST),
                SyntheticClean::Clean(SCOPE, Generation(3)),
            ]
            .map(|clean| {
                let evidence = SyntheticReopening { clean, ..REOPENING };
                (evidence, Refusal::EvidenceIncomplete)
            }),
        );
        cases.extend(MISMATCHES.map(|(closure, why)| {
            let evidence = SyntheticReopening {
                closure,
                ..REOPENING
            };
            (evidence, why)
        }));
        for (evidence, why) in cases {
            let drained = owner.drain(&CLOSURE, &mut host, DEADLINE).unwrap();
            assert_eq!(owner.reopen(drained, &evidence, &mut host), Err(why));
            assert_eq!(phase(&authority), CLOSED);
            assert_eq!(authority.try_admit(&REQUEST).unwrap_err(), Refusal::NotOpen);
        }
        let drained = owner.drain(&CLOSURE, &mut host, DEADLINE).unwrap();
        assert_eq!(owner.reopen(drained, &REOPENING, &mut host), Ok(SECOND));
    }

    #[test]
    fn a_job_that_is_no_longer_settled_prevents_the_reopening() {
        for found in UNSETTLED {
            let authority = open_authority();
            let mut host = FakeHost::new(&authority);
            let mut owner = close_and_stop(&authority, &mut host);
            let drained = owner.drain(&CLOSURE, &mut host, DEADLINE).unwrap();
            host.found.insert("bridge", found);
            assert_eq!(
                owner.reopen(drained, &REOPENING, &mut host),
                Err(Refusal::JobUnsettled)
            );
            assert_eq!(phase(&authority), CLOSED);
        }
    }

    #[test]
    fn a_stale_or_repeated_release_takes_nothing_from_a_newer_generation() {
        let authority = open_authority();
        let mut host = FakeHost::new(&authority);
        let old = admit(&authority);
        let old_key = old.key;
        assert!(authority.end_request(old_key));
        // Already ended: the drop is a second release.
        drop(old);
        assert!(!authority.end_request(old_key));

        let mut owner = close_and_stop(&authority, &mut host);
        let drained = owner.drain(&CLOSURE, &mut host, DEADLINE).unwrap();
        owner.reopen(drained, &REOPENING, &mut host).unwrap();
        let new = authority
            .try_admit(&Request {
                generation: SECOND,
                ..REQUEST
            })
            .unwrap();
        let before = snapshot(&authority);
        assert!(!authority.end_request(old_key));
        // Not even with the number of a lease that is there.
        assert!(!authority.end_request(LeaseKey {
            id: new.key.id,
            generation: FIRST,
        }));
        assert_eq!(snapshot(&authority), before);
        assert_eq!(before.leases.len(), 1);
    }
}
