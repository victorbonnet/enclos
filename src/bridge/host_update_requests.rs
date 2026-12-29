//! `host.update.preview` from a paired device (ADR 0093, proposed): the
//! bridge's check of who asks, and the refusal [`host_updates`] gives. It
//! reads who the host's person is and the device's pairing, and nothing else.

use super::*;
use crate::bridge::host_updates::{self, HostUpdateAuthority, HostUpdateRefusal};
use enclos_protocol::device::host_update_v1::Refusal;

impl Hub {
    /// Answers the preview `device` asked for with message `of`. Who asks is
    /// read again at each one: what `authenticated` said is no authority.
    pub(super) fn host_update_preview(
        &self,
        store: &Store,
        device: &Device,
        person: &str,
        of: MessageId,
    ) -> ToDevice {
        let authority = match self.host_authority(store, device, person) {
            Ok(()) => HostUpdateAuthority::HostPerson,
            Err((ErrorCode::NotAllowed, _)) => HostUpdateAuthority::NotAllowed,
            Err(_) => HostUpdateAuthority::Unread,
        };
        let reason = match host_updates::answer_preview(authority) {
            HostUpdateRefusal::NotAllowed => Refusal::NotAllowed,
            HostUpdateRefusal::AuthorityUnread => Refusal::AuthorityUnavailable,
            // What is missing stays on the host.
            HostUpdateRefusal::Unsupported { .. } | HostUpdateRefusal::InvalidConfirmation => {
                Refusal::Unsupported
            }
        };
        ToDevice::HostUpdatePreviewRefused { of, reason }
    }
}
