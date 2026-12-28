//! Test fixture: an in-memory model of how installs that share one binary
//! could be admitted, one at a time, to change it, and of the mark that keeps
//! the others out until an interrupted change is recovered (ADR 0093,
//! proposed).
//!
//! Compiled for tests only, and called by nothing but its own tests.
//! Everything is fake: the root, its trust, the lock, the mark, the journal
//! and the effects are values in memory. No file, process, service or
//! database is touched.
//!
//! # Model
//!
//! - A [`FakeRoot`] stands for the one place beside a target. It refuses
//!   every guard until [`FakeRoot::initialize`] was called on it, once, while
//!   it was empty: a missing mark says nothing on a root nobody initialized.
//! - [`FakeRoot::try_acquire`] gives the only [`Guard`], or
//!   [`Refusal::Busy`]. It never waits.
//! - [`Guard::begin`] starts a transaction on a clean root;
//!   [`Guard::resume`] continues an unfinished one, only for a
//!   [`RecoveryContext`] whose whole [`Identity`] matches. Either gives an
//!   [`Admission`] once the mark is published.
//! - [`Admission::carry_out`] runs the effects of [`PLAN`] through an
//!   [`EffectPort`], each between a saved intent and a saved completion, and
//!   gives [`TerminalEvidence`] once the journal holds the end.
//! - [`Admission::finish`] takes that evidence, removes the mark, and only
//!   then retires the journal entry.
//!
//! The root is clean only when it has no mark, no staged mark and no journal
//! entry that is not retired. Whatever cannot be read as clean or as one
//! consistent unfinished transaction is [`Uncertain`], and admits nobody,
//! recovery included. An effect whose intent was saved is never run again
//! unless the port says it was never accepted.
//!
//! # Limits
//!
//! This shows how the model behaves under the faults its tests inject, and
//! nothing about a real host. It is not the shared-binary mark of ADR 0093
//! and does not stand in for it: real trust in a folder, detection of a
//! replayed or removed record, file system durability, races between
//! processes, service manager jobs, and which commands write or open a
//! database are all outside it. The only end it models is a completed plan;
//! restoring from copies is not modeled.

use std::cell::RefCell;
use std::rc::Rc;

/// What is contended: a folder's identity and the exact name in it, never
/// the inode or content of the file that name holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TargetKey {
    parent: (u64, u64),
    name: &'static [u8],
}

/// Who changes what, and where it is recorded. Two transactions are the same
/// only when all of it is equal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Identity {
    transaction: &'static str,
    /// The whole data root of the install, not a short label.
    owner: &'static str,
    target: TargetKey,
    journal: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Field {
    Transaction,
    Owner,
    Target,
    Journal,
}

impl Identity {
    /// The first field in which `other` differs.
    fn differs_from(&self, other: &Identity) -> Option<Field> {
        if self.transaction != other.transaction {
            Some(Field::Transaction)
        } else if self.owner != other.owner {
            Some(Field::Owner)
        } else if self.target != other.target {
            Some(Field::Target)
        } else if self.journal != other.journal {
            Some(Field::Journal)
        } else {
            None
        }
    }
}

/// The caller's own statement of the transaction it recovers. Nothing here
/// reads one back from a mark or a journal.
struct RecoveryContext {
    identity: Identity,
}

/// That the journal held the end of `identity`'s transaction. Made by
/// [`Admission::carry_out`]; [`Admission::finish`] checks it again.
#[derive(Debug)]
struct TerminalEvidence {
    identity: Identity,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FakeEffect {
    ReplaceTarget,
    StartServices,
}

/// Every effect of a transaction, in order.
const PLAN: [FakeEffect; 2] = [FakeEffect::ReplaceTarget, FakeEffect::StartServices];

/// What the port answers when asked to run an effect. Only
/// [`Reply::Completed`] says it is over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reply {
    Completed,
    /// Accepted, and still running.
    Running,
    /// Reported a failure, maybe after it took effect.
    Failed,
    Lost,
}

/// What the port finds of an effect asked for earlier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Observation {
    NeverAccepted,
    Running,
    Finished,
    Unknown,
}

trait EffectPort {
    fn run(&mut self, effect: FakeEffect) -> Reply;
    fn observe(&mut self, effect: FakeEffect) -> Observation;
}

/// Each change to the fake state, where a [`Fault`] can be injected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    JournalOpen,
    StageWrite,
    StageSync,
    Rename,
    MarkSync,
    JournalActive,
    JournalIntent,
    JournalCompletion,
    JournalTerminal,
    Unlink,
    UnlinkSync,
    JournalRetire,
}

/// How a step goes wrong, once. The first two report the same error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fault {
    NotDone,
    DoneButReportedFailed,
    /// The root stops being trusted just before the step.
    TrustLost,
}

/// Why the state admits nobody.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Uncertain {
    /// The step reported a failure: it may or may not have been done.
    Step(Step),
    RootNotTrusted,
    GuardNotHeld,
    StagedMarkLeft,
    UnknownMark,
    UnknownJournal,
    MarkMissing,
    MarkWithoutTransaction,
    SeveralUnfinished,
    RecordsDisagree(Field),
    EffectUnsettled(FakeEffect),
}

/// Every refusal but [`Refusal::Indeterminate`] means the refused call
/// changed nothing and asked for no effect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refusal {
    Busy,
    RootNotFresh,
    RootNotTrusted,
    WrongTarget,
    NeedsRecovery,
    NothingToRecover,
    ContextMismatch(Field),
    AlreadyUsed(Field),
    EvidenceMismatch(Field),
    NotTerminal,
    /// The state is or became uncertain; an earlier change or effect may
    /// stand.
    Indeterminate(Uncertain),
}

impl From<Uncertain> for Refusal {
    fn from(why: Uncertain) -> Refusal {
        Refusal::Indeterminate(why)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Inspection {
    Clean,
    NeedsRecovery,
    Indeterminate(Uncertain),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Trust {
    Uninitialized,
    Trusted,
    Lost,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MarkContent {
    Known(Identity),
    /// Another version, or not readable as a mark.
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct MarkFile {
    content: MarkContent,
    synced: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Names {
    staged: Option<MarkFile>,
    mark: Option<MarkFile>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// The mark may not be in place; no effect was asked for.
    Publishing,
    /// The mark is in place. `done` effects of [`PLAN`] completed; `intended`
    /// says the next one may have been asked for.
    Active {
        done: usize,
        intended: bool,
    },
    /// Every effect completed; only the mark's removal is left.
    Terminal,
    /// The mark is gone.
    Retired,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct JournalEntry {
    identity: Identity,
    phase: Phase,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct State {
    target: TargetKey,
    trust: Trust,
    holder: Option<u64>,
    guards_given: u64,
    /// The names as a running process sees them.
    visible: Names,
    /// The names as last synced: what [`Survives::Synced`] goes back to.
    synced: Names,
    journal: Vec<JournalEntry>,
    fault: Option<(Step, Fault)>,
}

/// What a simulated restart finds of names that were not synced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Survives {
    Synced,
    Visible,
}

/// The fake place beside one target. Clones are handles on the same place,
/// as two installs sharing the target have.
#[derive(Clone)]
struct FakeRoot(Rc<RefCell<State>>);

impl FakeRoot {
    fn uninitialized(target: TargetKey) -> FakeRoot {
        FakeRoot(Rc::new(RefCell::new(State {
            target,
            trust: Trust::Uninitialized,
            holder: None,
            guards_given: 0,
            visible: Names::default(),
            synced: Names::default(),
            journal: Vec::new(),
            fault: None,
        })))
    }

    /// Declares an empty root trusted. Never a way back from a root that was
    /// used or lost its trust.
    fn initialize(&self) -> Result<(), Refusal> {
        let mut state = self.0.borrow_mut();
        let empty = state.visible == Names::default()
            && state.synced == Names::default()
            && state.journal.is_empty();
        if state.trust != Trust::Uninitialized || !empty {
            return Err(Refusal::RootNotFresh);
        }
        state.trust = Trust::Trusted;
        Ok(())
    }

    fn try_acquire(&self, target: &TargetKey) -> Result<Guard, Refusal> {
        let mut state = self.0.borrow_mut();
        if state.trust != Trust::Trusted {
            return Err(Refusal::RootNotTrusted);
        }
        if state.target != *target {
            return Err(Refusal::WrongTarget);
        }
        if state.holder.is_some() {
            return Err(Refusal::Busy);
        }
        state.guards_given += 1;
        state.holder = Some(state.guards_given);
        Ok(Guard {
            root: self.clone(),
            id: state.guards_given,
        })
    }

    /// Every process ends: the lock is free, the records stay as `survives`
    /// says, and a file whose content was not synced is unreadable.
    fn restart(&self, survives: Survives) {
        let mut state = self.0.borrow_mut();
        let mut names = match survives {
            Survives::Synced => state.synced,
            Survives::Visible => state.visible,
        };
        for file in [&mut names.staged, &mut names.mark].into_iter().flatten() {
            if !file.synced {
                file.content = MarkContent::Unknown;
            }
        }
        state.visible = names;
        state.synced = names;
        state.holder = None;
        state.fault = None;
    }
}

/// The one admission to a root's records, until dropped. Not `Clone`; an
/// [`Admission`] borrows it mutably, so there is one of those at most.
#[derive(Debug)]
struct Guard {
    root: FakeRoot,
    id: u64,
}

impl std::fmt::Debug for FakeRoot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FakeRoot")
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        let mut state = self.root.0.borrow_mut();
        // After a restart the lock may be another guard's.
        if state.holder == Some(self.id) {
            state.holder = None;
        }
    }
}

impl Guard {
    fn inspect(&self) -> Inspection {
        match self.unfinished() {
            Ok(None) => Inspection::Clean,
            Ok(Some(_)) => Inspection::NeedsRecovery,
            Err(why) => Inspection::Indeterminate(why),
        }
    }

    fn begin(&mut self, identity: Identity) -> Result<Admission<'_>, Refusal> {
        if self.unfinished()?.is_some() {
            return Err(Refusal::NeedsRecovery);
        }
        {
            let state = self.root.0.borrow();
            if identity.target != state.target {
                return Err(Refusal::WrongTarget);
            }
            for past in &state.journal {
                if past.identity.transaction == identity.transaction {
                    return Err(Refusal::AlreadyUsed(Field::Transaction));
                }
                if past.identity.journal == identity.journal {
                    return Err(Refusal::AlreadyUsed(Field::Journal));
                }
            }
        }
        // Recorded before the mark exists, so that a missing mark after an
        // interruption is not read as a clean root.
        self.step(Step::JournalOpen, |state| {
            state.journal.push(JournalEntry {
                identity,
                phase: Phase::Publishing,
            });
        })?;
        self.publish(identity)?;
        Ok(Admission {
            guard: self,
            identity,
        })
    }

    fn resume(&mut self, context: &RecoveryContext) -> Result<Admission<'_>, Refusal> {
        let entry = self.unfinished()?.ok_or(Refusal::NothingToRecover)?;
        if let Some(field) = context.identity.differs_from(&entry.identity) {
            return Err(Refusal::ContextMismatch(field));
        }
        if entry.phase == Phase::Publishing {
            self.publish(entry.identity)?;
        }
        Ok(Admission {
            guard: self,
            identity: entry.identity,
        })
    }

    /// Puts the mark in place, or syncs the one a failed attempt left there,
    /// then records it as in force.
    fn publish(&self, identity: Identity) -> Result<(), Uncertain> {
        let in_place = self.root.0.borrow().visible.mark.is_some();
        if !in_place {
            self.step(Step::StageWrite, |state| {
                state.visible.staged = Some(MarkFile {
                    content: MarkContent::Known(identity),
                    synced: false,
                });
            })?;
            self.step(Step::StageSync, |state| {
                if let Some(staged) = &mut state.visible.staged {
                    staged.synced = true;
                }
            })?;
            self.step(Step::Rename, |state| {
                state.visible.mark = state.visible.staged.take();
            })?;
        }
        self.step(Step::MarkSync, |state| state.synced = state.visible)?;
        self.save(
            Step::JournalActive,
            &identity,
            Phase::Active {
                done: 0,
                intended: false,
            },
        )
    }

    /// The unfinished transaction, or `None` on a clean root.
    fn unfinished(&self) -> Result<Option<JournalEntry>, Uncertain> {
        self.check()?;
        let state = self.root.0.borrow();
        if state.visible.staged.is_some() {
            return Err(Uncertain::StagedMarkLeft);
        }
        let marked = match state.visible.mark.map(|file| file.content) {
            None => None,
            Some(MarkContent::Known(identity)) => Some(identity),
            Some(MarkContent::Unknown) => return Err(Uncertain::UnknownMark),
        };
        if state.journal.iter().any(|e| e.phase == Phase::Unknown) {
            return Err(Uncertain::UnknownJournal);
        }
        let mut open = state.journal.iter().filter(|e| e.phase != Phase::Retired);
        let entry = open.next().copied();
        if open.next().is_some() {
            return Err(Uncertain::SeveralUnfinished);
        }
        let Some(entry) = entry else {
            return match marked {
                None => Ok(None),
                Some(_) => Err(Uncertain::MarkWithoutTransaction),
            };
        };
        if entry.identity.target != state.target {
            return Err(Uncertain::RecordsDisagree(Field::Target));
        }
        match marked {
            Some(marked) => match marked.differs_from(&entry.identity) {
                Some(field) => Err(Uncertain::RecordsDisagree(field)),
                None => Ok(Some(entry)),
            },
            // Effects may have run under a mark that is no longer there.
            None if matches!(entry.phase, Phase::Active { .. }) => Err(Uncertain::MarkMissing),
            None => Ok(Some(entry)),
        }
    }

    /// That this guard still holds a root that is still trusted.
    fn check(&self) -> Result<(), Uncertain> {
        let state = self.root.0.borrow();
        if state.trust != Trust::Trusted {
            return Err(Uncertain::RootNotTrusted);
        }
        if state.holder != Some(self.id) {
            return Err(Uncertain::GuardNotHeld);
        }
        Ok(())
    }

    /// The only way the records change: checks the guard, then makes
    /// `change`, unless a fault is injected at `step`.
    fn step(&self, step: Step, change: impl FnOnce(&mut State)) -> Result<(), Uncertain> {
        self.check()?;
        let mut state = self.root.0.borrow_mut();
        match state.fault.take_if(|(at, _)| *at == step) {
            None => {
                change(&mut state);
                Ok(())
            }
            Some((_, Fault::NotDone)) => Err(Uncertain::Step(step)),
            Some((_, Fault::DoneButReportedFailed)) => {
                change(&mut state);
                Err(Uncertain::Step(step))
            }
            Some((_, Fault::TrustLost)) => {
                state.trust = Trust::Lost;
                Err(Uncertain::RootNotTrusted)
            }
        }
    }

    fn save(&self, step: Step, identity: &Identity, phase: Phase) -> Result<(), Uncertain> {
        self.step(step, |state| {
            for entry in &mut state.journal {
                if entry.identity == *identity {
                    entry.phase = phase;
                }
            }
        })
    }
}

/// One transaction admitted under a guard. An error consumes it: going on
/// takes [`Guard::resume`], which reads the records again.
#[derive(Debug)]
struct Admission<'g> {
    guard: &'g mut Guard,
    identity: Identity,
}

impl Admission<'_> {
    /// Runs what is left of [`PLAN`], then records the end.
    fn carry_out(self, port: &mut dyn EffectPort) -> Result<(Self, TerminalEvidence), Refusal> {
        loop {
            let (done, intended) = match self.phase()? {
                Phase::Active { done, intended } => (done, intended),
                Phase::Terminal => {
                    let identity = self.identity;
                    return Ok((self, TerminalEvidence { identity }));
                }
                Phase::Publishing | Phase::Retired | Phase::Unknown => {
                    return Err(Uncertain::UnknownJournal.into());
                }
            };
            let Some(&effect) = PLAN.get(done) else {
                self.save(Step::JournalTerminal, Phase::Terminal)?;
                continue;
            };
            let finished = intended
                && match port.observe(effect) {
                    Observation::Finished => true,
                    Observation::NeverAccepted => false,
                    Observation::Running | Observation::Unknown => {
                        return Err(Uncertain::EffectUnsettled(effect).into());
                    }
                };
            if !finished {
                let intent = Phase::Active {
                    done,
                    intended: true,
                };
                self.save(Step::JournalIntent, intent)?;
                match port.run(effect) {
                    Reply::Completed => {}
                    Reply::Running | Reply::Failed | Reply::Lost => {
                        return Err(Uncertain::EffectUnsettled(effect).into());
                    }
                }
            }
            let completed = Phase::Active {
                done: done + 1,
                intended: false,
            };
            self.save(Step::JournalCompletion, completed)?;
        }
    }

    /// Removes the mark, given the evidence of this same transaction's end
    /// and a journal that says so too.
    fn finish(self, evidence: TerminalEvidence) -> Result<(), Refusal> {
        let phase = self.phase()?;
        if let Some(field) = evidence.identity.differs_from(&self.identity) {
            return Err(Refusal::EvidenceMismatch(field));
        }
        if phase != Phase::Terminal {
            return Err(Refusal::NotTerminal);
        }
        // Already gone when an earlier removal was interrupted.
        let in_place = self.guard.root.0.borrow().visible.mark.is_some();
        if in_place {
            self.guard
                .step(Step::Unlink, |state| state.visible.mark = None)?;
        }
        self.guard
            .step(Step::UnlinkSync, |state| state.synced = state.visible)?;
        // Last: until here the entry keeps the root closed without the mark.
        self.save(Step::JournalRetire, Phase::Retired)?;
        Ok(())
    }

    /// The journal's phase, once the records still agree on this transaction.
    fn phase(&self) -> Result<Phase, Uncertain> {
        let entry = self
            .guard
            .unfinished()?
            .ok_or(Uncertain::MarkWithoutTransaction)?;
        match entry.identity.differs_from(&self.identity) {
            Some(field) => Err(Uncertain::RecordsDisagree(field)),
            None => Ok(entry.phase),
        }
    }

    fn save(&self, step: Step, phase: Phase) -> Result<(), Uncertain> {
        self.guard.save(step, &self.identity, phase)
    }
}

mod tests {
    use super::*;

    const TARGET: TargetKey = TargetKey {
        parent: (1, 100),
        name: b"enclos",
    };
    const OTHER_TARGET: TargetKey = TargetKey {
        parent: (1, 100),
        name: b"enclos-dev",
    };
    const FIRST: Identity = Identity {
        transaction: "transaction-1",
        owner: "/fake/home-a",
        target: TARGET,
        journal: "journal-1",
    };
    /// Another install's transaction on the same target.
    const SECOND: Identity = Identity {
        transaction: "transaction-2",
        owner: "/fake/home-b",
        target: TARGET,
        journal: "journal-2",
    };

    /// How the next guard comes about after a failure: the process went on,
    /// or it ended and something of its records survived.
    const AFTERWARDS: [Option<Survives>; 3] =
        [None, Some(Survives::Synced), Some(Survives::Visible)];
    const REPORTED_FAILURES: [Fault; 2] = [Fault::NotDone, Fault::DoneButReportedFailed];

    /// `FIRST` with only `field` changed.
    fn first_but(field: Field) -> Identity {
        let mut identity = FIRST;
        match field {
            Field::Transaction => identity.transaction = SECOND.transaction,
            Field::Owner => identity.owner = SECOND.owner,
            Field::Target => identity.target = OTHER_TARGET,
            Field::Journal => identity.journal = SECOND.journal,
        }
        identity
    }

    const FIELDS: [Field; 4] = [
        Field::Transaction,
        Field::Owner,
        Field::Target,
        Field::Journal,
    ];

    /// Records what took effect, and fails the test when an effect is asked
    /// for without a synced mark in place.
    struct FakePort {
        root: FakeRoot,
        applied: Vec<FakeEffect>,
        /// Answers this once for this effect, which takes effect all the same.
        reply: Option<(FakeEffect, Reply)>,
        /// Answers this to every question instead of what took effect.
        observation: Option<Observation>,
    }

    impl FakePort {
        fn new(root: &FakeRoot) -> FakePort {
            FakePort {
                root: root.clone(),
                applied: Vec::new(),
                reply: None,
                observation: None,
            }
        }
    }

    impl EffectPort for FakePort {
        fn run(&mut self, effect: FakeEffect) -> Reply {
            let state = self.root.0.borrow();
            assert!(state.synced.mark.is_some_and(|mark| mark.synced));
            assert_eq!(state.synced, state.visible);
            assert!(state.holder.is_some());
            self.applied.push(effect);
            match self.reply.take_if(|(at, _)| *at == effect) {
                Some((_, reply)) => reply,
                None => Reply::Completed,
            }
        }

        fn observe(&mut self, effect: FakeEffect) -> Observation {
            self.observation
                .unwrap_or(if self.applied.contains(&effect) {
                    Observation::Finished
                } else {
                    Observation::NeverAccepted
                })
        }
    }

    fn trusted_root() -> FakeRoot {
        let root = FakeRoot::uninitialized(TARGET);
        root.initialize().unwrap();
        root
    }

    fn acquire(root: &FakeRoot) -> Guard {
        root.try_acquire(&TARGET).unwrap()
    }

    fn context(identity: Identity) -> RecoveryContext {
        RecoveryContext { identity }
    }

    fn inject(root: &FakeRoot, step: Step, fault: Fault) {
        root.0.borrow_mut().fault = Some((step, fault));
    }

    fn snapshot(root: &FakeRoot) -> State {
        root.0.borrow().clone()
    }

    fn known(identity: Identity) -> Option<MarkFile> {
        Some(MarkFile {
            content: MarkContent::Known(identity),
            synced: true,
        })
    }

    fn put_mark(root: &FakeRoot, mark: Option<MarkFile>) {
        let mut state = root.0.borrow_mut();
        state.visible.mark = mark;
        state.synced.mark = mark;
    }

    /// A whole transaction under a fresh guard.
    fn run_all(root: &FakeRoot, port: &mut FakePort, identity: Identity) -> Result<(), Refusal> {
        let mut guard = root.try_acquire(&TARGET)?;
        let (admission, evidence) = guard.begin(identity)?.carry_out(port)?;
        admission.finish(evidence)
    }

    /// A whole recovery under a fresh guard.
    fn recover(root: &FakeRoot, port: &mut FakePort, identity: Identity) -> Result<(), Refusal> {
        let mut guard = root.try_acquire(&TARGET)?;
        let (admission, evidence) = guard.resume(&context(identity))?.carry_out(port)?;
        admission.finish(evidence)
    }

    /// A root where `FIRST` is admitted and its process then ended.
    fn interrupted_root() -> FakeRoot {
        let root = trusted_root();
        acquire(&root).begin(FIRST).unwrap();
        root.restart(Survives::Synced);
        root
    }

    /// That nobody is admitted for `why`, whatever they ask, and that asking
    /// changes no record.
    fn assert_closed(root: &FakeRoot, why: Uncertain) {
        let mut guard = acquire(root);
        let before = snapshot(root);
        assert_eq!(guard.inspect(), Inspection::Indeterminate(why));
        for identity in [FIRST, SECOND] {
            assert_eq!(guard.begin(identity).unwrap_err(), why.into());
            assert_eq!(guard.resume(&context(identity)).unwrap_err(), why.into());
        }
        assert_eq!(snapshot(root), before);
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
    fn guard_admission_and_evidence_are_not_clone() {
        assert_not_clone!(Guard);
        assert_not_clone!(Admission<'static>);
        assert_not_clone!(TerminalEvidence);
    }

    #[test]
    fn a_root_admits_nobody_until_initialized_while_empty_and_only_once() {
        let root = FakeRoot::uninitialized(TARGET);
        assert_eq!(
            root.try_acquire(&TARGET).unwrap_err(),
            Refusal::RootNotTrusted
        );
        root.initialize().unwrap();
        assert_eq!(acquire(&root).inspect(), Inspection::Clean);
        assert_eq!(root.initialize(), Err(Refusal::RootNotFresh));

        let used = FakeRoot::uninitialized(TARGET);
        put_mark(&used, known(FIRST));
        assert_eq!(used.initialize(), Err(Refusal::RootNotFresh));
        assert_eq!(
            used.try_acquire(&TARGET).unwrap_err(),
            Refusal::RootNotTrusted
        );
    }

    #[test]
    fn a_whole_transaction_runs_each_effect_once_and_leaves_the_root_clean() {
        let root = trusted_root();
        let mut port = FakePort::new(&root);
        run_all(&root, &mut port, FIRST).unwrap();
        assert_eq!(port.applied, PLAN);
        assert_eq!(snapshot(&root).synced, Names::default());
        assert_eq!(acquire(&root).inspect(), Inspection::Clean);

        // The other install's turn, with nothing left over from the first.
        run_all(&root, &mut port, SECOND).unwrap();
        assert_eq!(port.applied, [PLAN, PLAN].concat());
    }

    #[test]
    fn a_second_install_is_busy_until_the_guard_is_dropped() {
        let root = trusted_root();
        let other_install = root.clone();
        let mut port = FakePort::new(&root);
        let mut guard = acquire(&root);
        let before = snapshot(&root);
        assert_eq!(
            run_all(&other_install, &mut port, SECOND),
            Err(Refusal::Busy)
        );
        assert_eq!(snapshot(&root), before);

        let admission = guard.begin(FIRST).unwrap();
        assert_eq!(
            recover(&other_install, &mut port, FIRST),
            Err(Refusal::Busy)
        );
        assert_eq!(port.applied, []);
        let (admission, evidence) = admission.carry_out(&mut port).unwrap();
        admission.finish(evidence).unwrap();
        assert_eq!(
            run_all(&other_install, &mut port, SECOND),
            Err(Refusal::Busy)
        );
        assert_eq!(port.applied, PLAN);

        drop(guard);
        run_all(&other_install, &mut port, SECOND).unwrap();
    }

    #[test]
    fn a_guard_from_before_a_restart_neither_acts_nor_releases_the_new_one() {
        let root = trusted_root();
        let mut port = FakePort::new(&root);
        let mut stale = acquire(&root);
        let admission = stale.begin(FIRST).unwrap();
        root.restart(Survives::Synced);
        let current = acquire(&root);
        let before = snapshot(&root);

        let lost = Refusal::Indeterminate(Uncertain::GuardNotHeld);
        assert_eq!(admission.carry_out(&mut port).unwrap_err(), lost);
        assert_eq!(stale.begin(SECOND).unwrap_err(), lost);
        assert_eq!(stale.resume(&context(FIRST)).unwrap_err(), lost);
        drop(stale);
        assert_eq!(snapshot(&root), before);
        assert_eq!(port.applied, []);
        assert_eq!(root.try_acquire(&TARGET).unwrap_err(), Refusal::Busy);
        assert_eq!(current.inspect(), Inspection::NeedsRecovery);
    }

    #[test]
    fn another_target_is_refused_here_and_free_on_its_own_root() {
        let root = trusted_root();
        assert_eq!(
            root.try_acquire(&OTHER_TARGET).unwrap_err(),
            Refusal::WrongTarget
        );
        let mut guard = acquire(&root);
        let before = snapshot(&root);
        assert_eq!(
            guard.begin(first_but(Field::Target)).unwrap_err(),
            Refusal::WrongTarget
        );
        assert_eq!(snapshot(&root), before);

        let other = FakeRoot::uninitialized(OTHER_TARGET);
        other.initialize().unwrap();
        let mut other_guard = other.try_acquire(&OTHER_TARGET).unwrap();
        other_guard.begin(first_but(Field::Target)).unwrap();
        assert_eq!(guard.inspect(), Inspection::Clean);
    }

    #[test]
    fn an_ended_process_leaves_the_root_closed_to_everyone_but_its_recovery() {
        let root = interrupted_root();
        let mut port = FakePort::new(&root);
        let before = snapshot(&root).visible;
        for identity in [FIRST, SECOND] {
            assert_eq!(
                run_all(&root, &mut port, identity),
                Err(Refusal::NeedsRecovery)
            );
        }
        assert_eq!(snapshot(&root).visible, before);
        assert_eq!(port.applied, []);

        recover(&root, &mut port, FIRST).unwrap();
        assert_eq!(port.applied, PLAN);
        run_all(&root, &mut port, SECOND).unwrap();
    }

    #[test]
    fn a_failed_publication_runs_no_effect_and_is_recovered_or_stays_closed() {
        #[derive(Debug, PartialEq)]
        enum Left {
            Nothing,
            Recoverable,
            StagedMark,
        }
        let steps = [
            Step::JournalOpen,
            Step::StageWrite,
            Step::StageSync,
            Step::Rename,
            Step::MarkSync,
            Step::JournalActive,
        ];
        for step in steps {
            for fault in REPORTED_FAILURES {
                for afterwards in AFTERWARDS {
                    let case = format!("{step:?} {fault:?} {afterwards:?}");
                    let left = match (step, fault) {
                        (Step::JournalOpen, Fault::NotDone) => Left::Nothing,
                        // The staged file is there, unless a restart lost
                        // its name, which was never synced.
                        (Step::StageWrite, Fault::DoneButReportedFailed)
                        | (Step::StageSync, _)
                        | (Step::Rename, Fault::NotDone)
                            if afterwards != Some(Survives::Synced) =>
                        {
                            Left::StagedMark
                        }
                        _ => Left::Recoverable,
                    };

                    let root = trusted_root();
                    let mut port = FakePort::new(&root);
                    inject(&root, step, fault);
                    assert_eq!(
                        run_all(&root, &mut port, FIRST),
                        Err(Uncertain::Step(step).into()),
                        "{case}"
                    );
                    assert_eq!(port.applied, [], "{case}");
                    if let Some(survives) = afterwards {
                        root.restart(survives);
                    }

                    match left {
                        Left::Nothing => {
                            assert_eq!(acquire(&root).inspect(), Inspection::Clean, "{case}");
                        }
                        Left::StagedMark => assert_closed(&root, Uncertain::StagedMarkLeft),
                        Left::Recoverable => {
                            assert_eq!(
                                run_all(&root, &mut port, SECOND),
                                Err(Refusal::NeedsRecovery),
                                "{case}"
                            );
                            assert_eq!(port.applied, [], "{case}");
                            recover(&root, &mut port, FIRST).unwrap();
                            assert_eq!(port.applied, PLAN, "{case}");
                            assert_eq!(acquire(&root).inspect(), Inspection::Clean, "{case}");
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn a_failed_republication_during_recovery_runs_no_effect() {
        let steps = [
            Step::StageWrite,
            Step::StageSync,
            Step::Rename,
            Step::MarkSync,
            Step::JournalActive,
        ];
        for step in steps {
            for fault in REPORTED_FAILURES {
                let root = trusted_root();
                let mut port = FakePort::new(&root);
                inject(&root, Step::JournalOpen, Fault::DoneButReportedFailed);
                run_all(&root, &mut port, FIRST).unwrap_err();
                inject(&root, step, fault);
                assert_eq!(
                    recover(&root, &mut port, FIRST),
                    Err(Uncertain::Step(step).into())
                );
                assert_eq!(port.applied, []);
                assert_ne!(acquire(&root).inspect(), Inspection::Clean);
            }
        }
    }

    #[test]
    fn a_failed_journal_save_around_an_effect_never_repeats_it() {
        for (step, applied) in [
            (Step::JournalIntent, &PLAN[..0]),
            (Step::JournalCompletion, &PLAN[..1]),
            (Step::JournalTerminal, &PLAN[..]),
        ] {
            for fault in REPORTED_FAILURES {
                for afterwards in AFTERWARDS {
                    let case = format!("{step:?} {fault:?} {afterwards:?}");
                    let root = trusted_root();
                    let mut port = FakePort::new(&root);
                    inject(&root, step, fault);
                    assert_eq!(
                        run_all(&root, &mut port, FIRST),
                        Err(Uncertain::Step(step).into()),
                        "{case}"
                    );
                    assert_eq!(port.applied, applied, "{case}");
                    if let Some(survives) = afterwards {
                        root.restart(survives);
                    }
                    assert_eq!(snapshot(&root).synced.mark, known(FIRST), "{case}");
                    assert_eq!(
                        run_all(&root, &mut port, SECOND),
                        Err(Refusal::NeedsRecovery),
                        "{case}"
                    );
                    recover(&root, &mut port, FIRST).unwrap();
                    assert_eq!(port.applied, PLAN, "{case}");
                }
            }
        }
    }

    #[test]
    fn an_effect_without_a_known_end_keeps_the_mark_and_is_not_repeated() {
        for (effect, applied) in [
            (FakeEffect::ReplaceTarget, &PLAN[..1]),
            (FakeEffect::StartServices, &PLAN[..]),
        ] {
            for reply in [Reply::Running, Reply::Failed, Reply::Lost] {
                let unsettled = Err(Uncertain::EffectUnsettled(effect).into());
                let root = trusted_root();
                let mut port = FakePort::new(&root);
                port.reply = Some((effect, reply));
                assert_eq!(run_all(&root, &mut port, FIRST), unsettled);

                for observation in [Observation::Running, Observation::Unknown] {
                    root.restart(Survives::Synced);
                    port.observation = Some(observation);
                    assert_eq!(recover(&root, &mut port, FIRST), unsettled);
                    assert_eq!(port.applied, applied);
                    assert_eq!(snapshot(&root).synced.mark, known(FIRST));
                }

                port.observation = None;
                recover(&root, &mut port, FIRST).unwrap();
                assert_eq!(port.applied, PLAN);
            }
        }
    }

    #[test]
    fn recovery_needs_the_whole_identity_of_the_unfinished_transaction() {
        let root = interrupted_root();
        let mut guard = acquire(&root);
        let before = snapshot(&root);
        for field in FIELDS {
            assert_eq!(
                guard.resume(&context(first_but(field))).unwrap_err(),
                Refusal::ContextMismatch(field)
            );
        }
        assert_eq!(snapshot(&root), before);
        guard.resume(&context(FIRST)).unwrap();
    }

    #[test]
    fn a_mark_that_disagrees_with_the_journal_closes_the_root() {
        for field in FIELDS {
            let root = interrupted_root();
            put_mark(&root, known(first_but(field)));
            assert_closed(&root, Uncertain::RecordsDisagree(field));
            // Not to a context that matches the mark either.
            assert_eq!(
                acquire(&root)
                    .resume(&context(first_but(field)))
                    .unwrap_err(),
                Uncertain::RecordsDisagree(field).into()
            );
        }
    }

    #[test]
    fn a_journal_for_another_target_closes_the_root() {
        let root = interrupted_root();
        let moved = first_but(Field::Target);
        root.0.borrow_mut().journal[0].identity = moved;
        put_mark(&root, known(moved));
        assert_closed(&root, Uncertain::RecordsDisagree(Field::Target));
    }

    #[test]
    fn unknown_or_missing_records_close_the_root() {
        let unknown = Some(MarkFile {
            content: MarkContent::Unknown,
            synced: true,
        });

        let root = trusted_root();
        put_mark(&root, unknown);
        assert_closed(&root, Uncertain::UnknownMark);

        let root = interrupted_root();
        put_mark(&root, unknown);
        assert_closed(&root, Uncertain::UnknownMark);

        let root = interrupted_root();
        put_mark(&root, None);
        assert_closed(&root, Uncertain::MarkMissing);

        let root = interrupted_root();
        root.0.borrow_mut().journal[0].phase = Phase::Unknown;
        assert_closed(&root, Uncertain::UnknownJournal);

        let root = interrupted_root();
        root.0.borrow_mut().journal.clear();
        assert_closed(&root, Uncertain::MarkWithoutTransaction);

        let root = interrupted_root();
        root.0.borrow_mut().journal.push(JournalEntry {
            identity: SECOND,
            phase: Phase::Publishing,
        });
        assert_closed(&root, Uncertain::SeveralUnfinished);
    }

    #[test]
    fn records_changed_under_an_admission_stop_it_before_the_next_effect() {
        let root = trusted_root();
        let mut port = FakePort::new(&root);
        let mut guard = acquire(&root);
        let admission = guard.begin(FIRST).unwrap();
        put_mark(&root, known(first_but(Field::Owner)));
        assert_eq!(
            admission.carry_out(&mut port).unwrap_err(),
            Uncertain::RecordsDisagree(Field::Owner).into()
        );
        assert_eq!(port.applied, []);
    }

    #[test]
    fn the_mark_is_not_removed_without_this_transactions_terminal_evidence() {
        // Evidence of an end the journal does not hold.
        let root = trusted_root();
        let mut port = FakePort::new(&root);
        let mut guard = acquire(&root);
        let before_end = guard.begin(FIRST).unwrap();
        let marked = snapshot(&root);
        assert_eq!(
            before_end.finish(TerminalEvidence { identity: FIRST }),
            Err(Refusal::NotTerminal)
        );
        assert_eq!(snapshot(&root), marked);

        // Evidence of something else's end.
        for field in FIELDS {
            let (ended, _) = guard
                .resume(&context(FIRST))
                .unwrap()
                .carry_out(&mut port)
                .unwrap();
            let ended_state = snapshot(&root);
            let identity = first_but(field);
            assert_eq!(
                ended.finish(TerminalEvidence { identity }),
                Err(Refusal::EvidenceMismatch(field))
            );
            assert_eq!(snapshot(&root), ended_state);
            assert_eq!(ended_state.synced.mark, known(FIRST));
        }

        drop(guard);
        recover(&root, &mut port, FIRST).unwrap();
        assert_eq!(port.applied, PLAN);
    }

    #[test]
    fn a_failed_removal_stays_closed_until_recovered_without_any_effect() {
        for step in [Step::Unlink, Step::UnlinkSync, Step::JournalRetire] {
            for fault in REPORTED_FAILURES {
                for afterwards in AFTERWARDS {
                    let case = format!("{step:?} {fault:?} {afterwards:?}");
                    let root = trusted_root();
                    let mut port = FakePort::new(&root);
                    inject(&root, step, fault);
                    assert_eq!(
                        run_all(&root, &mut port, FIRST),
                        Err(Uncertain::Step(step).into()),
                        "{case}"
                    );
                    if let Some(survives) = afterwards {
                        root.restart(survives);
                    }

                    // From here on the port must not even be asked.
                    port.observation = Some(Observation::Unknown);
                    if (step, fault) != (Step::JournalRetire, Fault::DoneButReportedFailed) {
                        assert_eq!(
                            run_all(&root, &mut port, SECOND),
                            Err(Refusal::NeedsRecovery),
                            "{case}"
                        );
                        recover(&root, &mut port, FIRST).unwrap();
                    }
                    assert_eq!(port.applied, PLAN, "{case}");
                    assert_eq!(snapshot(&root).synced, Names::default(), "{case}");
                    assert_eq!(acquire(&root).inspect(), Inspection::Clean, "{case}");
                }
            }
        }
    }

    #[test]
    fn a_finished_transaction_is_not_run_or_recovered_again() {
        let root = trusted_root();
        let mut port = FakePort::new(&root);
        run_all(&root, &mut port, FIRST).unwrap();
        for (identity, field) in [
            (FIRST, Field::Transaction),
            (first_but(Field::Journal), Field::Transaction),
            (first_but(Field::Transaction), Field::Journal),
        ] {
            assert_eq!(
                run_all(&root, &mut port, identity),
                Err(Refusal::AlreadyUsed(field))
            );
        }
        assert_eq!(
            recover(&root, &mut port, FIRST),
            Err(Refusal::NothingToRecover)
        );
        assert_eq!(port.applied, PLAN);

        // Its old mark put back.
        put_mark(&root, known(FIRST));
        assert_closed(&root, Uncertain::MarkWithoutTransaction);
    }

    #[test]
    fn a_root_that_loses_its_trust_stops_at_that_step_for_good() {
        for (step, applied) in [
            (Step::JournalOpen, &PLAN[..0]),
            (Step::StageWrite, &PLAN[..0]),
            (Step::StageSync, &PLAN[..0]),
            (Step::Rename, &PLAN[..0]),
            (Step::MarkSync, &PLAN[..0]),
            (Step::JournalActive, &PLAN[..0]),
            (Step::JournalIntent, &PLAN[..0]),
            (Step::JournalCompletion, &PLAN[..1]),
            (Step::JournalTerminal, &PLAN[..]),
            (Step::Unlink, &PLAN[..]),
            (Step::UnlinkSync, &PLAN[..]),
            (Step::JournalRetire, &PLAN[..]),
        ] {
            let root = trusted_root();
            let mut port = FakePort::new(&root);
            inject(&root, step, Fault::TrustLost);
            assert_eq!(
                run_all(&root, &mut port, FIRST),
                Err(Uncertain::RootNotTrusted.into()),
                "{step:?}"
            );
            root.restart(Survives::Visible);
            assert_eq!(
                recover(&root, &mut port, FIRST),
                Err(Refusal::RootNotTrusted),
                "{step:?}"
            );
            assert_eq!(root.initialize(), Err(Refusal::RootNotFresh), "{step:?}");
            assert_eq!(port.applied, applied, "{step:?}");
        }
    }
}
