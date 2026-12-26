//! What waits to be written to one connected device: bounded, so that a
//! device that reads slowly, or a loop that writes for it, fills no memory.

use std::net::{Shutdown, TcpStream};
use std::sync::mpsc::{Receiver, SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, Mutex};

use enclos_protocol::device::ToDevice;

/// How many messages may wait for one device. Above the burst of usage
/// reports one agent may make (`docs/protocol.md`).
pub(super) const CAPACITY: usize = 4096;

/// Why the connection of an overfull device ends.
pub(super) const OVERFULL: &str =
    "too much waited to be sent to the device; it connects again and syncs";

/// A message the outbox did not take: its session ended, or ends now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct NotTaken;

/// The sending half of a device's outbox. The first message that finds it
/// full ends the connection, and nothing is taken after it: what the device
/// was sent then has no gap, and once connected again it syncs what the
/// store holds from there.
#[derive(Clone)]
pub(super) struct Outbox(Half);

#[derive(Clone)]
enum Half {
    Device {
        sender: SyncSender<ToDevice>,
        connection: Arc<TcpStream>,
        /// Held while a message is left, so none follows the one refused.
        overfull: Arc<Mutex<bool>>,
    },
    /// A test's, with no connection behind it.
    #[cfg(test)]
    Test(std::sync::mpsc::Sender<ToDevice>),
}

impl Outbox {
    /// The outbox of the device at the other end of `connection`.
    pub(super) fn of(connection: TcpStream, capacity: usize) -> (Outbox, Receiver<ToDevice>) {
        let (sender, receiver) = sync_channel(capacity);
        let half = Half::Device {
            sender,
            connection: Arc::new(connection),
            overfull: Arc::new(Mutex::new(false)),
        };
        (Outbox(half), receiver)
    }

    /// Leaves `message` for the device's session, without waiting for
    /// room.
    pub(super) fn send(&self, message: ToDevice) -> Result<(), NotTaken> {
        match &self.0 {
            Half::Device {
                sender,
                connection,
                overfull,
            } => {
                let mut overfull = overfull.lock().unwrap_or_else(crate::bridge::poisoned);
                if *overfull {
                    return Err(NotTaken);
                }
                sender.try_send(message).map_err(|e| {
                    // Not when its session ended already
                    if matches!(e, TrySendError::Full(_)) {
                        *overfull = true;
                        // It ends at once, even one stuck in a write.
                        let _ = connection.shutdown(Shutdown::Both);
                    }
                    NotTaken
                })
            }
            #[cfg(test)]
            Half::Test(sender) => sender.send(message).map_err(|_| NotTaken),
        }
    }

    /// Whether a message found it full.
    pub(super) fn overfull(&self) -> bool {
        match &self.0 {
            Half::Device { overfull, .. } => {
                *overfull.lock().unwrap_or_else(crate::bridge::poisoned)
            }
            #[cfg(test)]
            Half::Test(_) => false,
        }
    }
}

#[cfg(test)]
impl From<std::sync::mpsc::Sender<ToDevice>> for Outbox {
    fn from(sender: std::sync::mpsc::Sender<ToDevice>) -> Outbox {
        Outbox(Half::Test(sender))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    #[test]
    fn a_full_outbox_ends_the_connection_and_takes_nothing_more() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut device = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (connection, _) = listener.accept().unwrap();
        let (outbox, waiting) = Outbox::of(connection, 2);
        let message = |n: usize| ToDevice::PairRefused {
            reason: n.to_string(),
        };
        outbox.send(message(0)).unwrap();
        outbox.send(message(1)).unwrap();
        assert!(!outbox.overfull());
        // A clone, as a deletion under way holds, is the same outbox.
        assert!(outbox.clone().send(message(2)).is_err());
        assert!(outbox.overfull());
        device
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        assert_eq!(device.read(&mut [0u8; 1]).unwrap(), 0);
        // Room again changes nothing: a later message would leave a gap.
        assert_eq!(waiting.try_recv().unwrap(), message(0));
        assert!(outbox.send(message(3)).is_err());
        assert_eq!(waiting.try_iter().collect::<Vec<_>>(), [message(1)]);
    }
}
