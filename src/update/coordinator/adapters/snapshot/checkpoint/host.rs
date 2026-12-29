use super::*;
use serde_json::json;
use std::cell::RefCell;

thread_local! {
    static ARMED: RefCell<Option<Session>> = const { RefCell::new(None) };
}

pub(in super::super) struct Guard;

impl Drop for Guard {
    fn drop(&mut self) {
        ARMED.take();
    }
}

pub(in super::super) fn arm(
    layout: &Layout,
    binary: &Path,
    recover: bool,
) -> Result<Option<Guard>, PortError> {
    match std::env::var_os(SELECTOR) {
        None => return Ok(None),
        Some(value) if value == VERSION => (),
        _ => return Err(error(invalid())),
    }
    if ARMED.with_borrow(Option::is_some) {
        return Err(error(invalid()));
    }
    let session = Session::inherited(
        binary,
        &layout.data().canonicalize().map_err(error)?,
        recover,
    )?;
    ARMED.set(Some(session));
    Ok(Some(Guard))
}

// Reject an ineligible unit experiment before even the first stop.
pub(in super::super) fn check_running(running: &[ServiceLabel]) -> Result<(), PortError> {
    let selected = ARMED.with_borrow(|slot| slot.as_ref().map(|s| s.plan.case));
    if matches!(selected, Some(Case::Stop | Case::Start)) && running.len() < 2 {
        return Err(error(invalid()));
    }
    Ok(())
}

fn take(case: Case) -> Option<Session> {
    ARMED.with_borrow_mut(|slot| slot.take_if(|s| s.plan.case == case))
}

pub(in super::super) fn unit(
    case: Case,
    t: &Transaction,
    label: &ServiceLabel,
) -> Result<(), PortError> {
    if let Some(session) = take(case) {
        let saved: Vec<_> = t
            .stop_order
            .iter()
            .filter(|l| t.units.get(*l) == Some(&true))
            .collect();
        if saved.len() < 2 || t.units.get(label.as_str()) != Some(&true) {
            return Err(error(invalid()));
        }
        session
            .pause(
                &t.id,
                json!({"ordinal":1, "confirmed":[label.as_str()], "running":saved}),
            )
            .map_err(error)?;
    }
    Ok(())
}

pub(in super::super) fn begin_copy(
    t: &Transaction,
    source: &mut File,
    target: &mut File,
) -> Result<(), PortError> {
    if let Some(session) = take(Case::CopyBinary) {
        let written = partial(source, target, &t.binary).map_err(error)?;
        let dest = target.metadata().map_err(error)?;
        let detail = json!({
            "source": t.binary, "written": written, "synced": false,
            "target": t.backup.join("enclos"), "device": dest.dev(),
            "inode": dest.ino(), "length": dest.len()
        });
        session.pause(&t.id, detail).map_err(error)?;
    }
    Ok(())
}

pub(in super::super) fn replaced(t: &Transaction) -> Result<(), PortError> {
    if let Some(session) = take(Case::Replace) {
        let live = identify(&t.binary.path)?;
        if live.sha256 != t.candidate.executable {
            return Err(error(invalid()));
        }
        session
            .pause(
                &t.id,
                json!({"old":t.binary,"candidate":t.candidate.executable,"live":live}),
            )
            .map_err(error)?;
    }
    Ok(())
}

pub(in super::super) fn healthy(id: &str, running: &[ServiceLabel]) -> Result<(), PortError> {
    if let Some(session) = take(Case::Health) {
        let labels: Vec<_> = running.iter().map(ServiceLabel::as_str).collect();
        session
            .pause(id, json!({"serves":true,"running":labels}))
            .map_err(error)?;
    }
    Ok(())
}

pub(in super::super) fn restored_stage(
    t: &Transaction,
    source: &Path,
    stage: &Path,
    target: &Path,
) -> Result<(), PortError> {
    if let Some(session) = take(Case::RestoreBinary) {
        let source = identify(source)?;
        let stage = identify(stage)?;
        let live = identify(target)?;
        if source.sha256 != t.binary.sha256 || stage.sha256 != source.sha256 {
            return Err(error(invalid()));
        }
        session
            .pause(
                &t.id,
                json!({"source":source,"stage":stage,"live":live,"synced":true}),
            )
            .map_err(error)?;
    }
    Ok(())
}
