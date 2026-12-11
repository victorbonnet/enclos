//! A runtime's task board, as the bridge relays it to the browser of the
//! host's person (ADR 0070, proposed): which of the runtime dashboard's
//! requests belong to the board, and what the bridge changes in them so the
//! browser stays on the board of one held task.
//!
//! A runtime declares this as data ([`RuntimeTaskBoard`]) on its dashboard
//! ([`super::RuntimeDashboard::task_board`]); matching a request against it
//! is the same for every runtime, and is here. A runtime that declares none
//! has no board the bridge can open.

use super::{RuntimeKind, adapter};

/// What the bridge does with a request the board allows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Relay {
    /// The board's page: the bridge adds [`RuntimeTaskBoard::select_board`]
    /// and [`RuntimeTaskBoard::open_task`] to it.
    Page,
    /// The dashboard's list of its plugins: only
    /// [`RuntimeTaskBoard::plugin`] is kept.
    Plugins,
    /// The list of boards: only the held task's board is kept
    /// ([`RuntimeTaskBoard::boards`]).
    Boards,
    /// A file the browser saves, never shows.
    Download,
    /// Passed on as it is.
    Plain,
}

/// One request the board allows: a method, and a path of `/`-separated
/// components. A component is a name, several names separated by `|`, `*`
/// (any one component), `{task}` (the held task's own id, and no other), or,
/// last only, `**` (any components, or none).
#[derive(Debug, Clone, Copy)]
pub struct BoardRoute {
    pub method: &'static str,
    pub path: &'static str,
    pub relay: Relay,
}

/// The fields of the runtime's list of boards.
#[derive(Debug, Clone, Copy)]
pub struct BoardList {
    /// The array of boards.
    pub list: &'static str,
    /// In a board, its id: the board part of a held task's id.
    pub id: &'static str,
    /// The board the page shows.
    pub current: &'static str,
}

/// A runtime's task board, in its dashboard.
#[derive(Debug)]
pub struct RuntimeTaskBoard {
    /// The path of the board's page under the dashboard, with no slash:
    /// where the browser is sent once its session is open.
    pub page: &'static str,
    /// Every request the board allows. Any other is refused.
    pub routes: &'static [BoardRoute],
    /// The start of the paths whose requests name a board: each is sent
    /// with [`Self::board_query`] set to the held task's board.
    pub scoped: &'static str,
    /// The query parameter that names the board.
    pub board_query: &'static str,
    /// Query parameters the browser never chooses: removed from every
    /// request. Holds `board_query`.
    pub withheld_query: &'static [&'static str],
    /// A request header of the dashboard's own session, passed on.
    pub session_header: Option<&'static str>,
    /// The dashboard plugin that is the board, by its `name` in the
    /// dashboard's list of plugins.
    pub plugin: &'static str,
    pub boards: BoardList,
    /// A script run before the page's own, which makes the page show one
    /// board: `BOARD` in it is replaced by the board's id as a quoted string.
    pub select_board: Option<&'static str>,
    /// A script that opens one task's details on the page: `TASK` in it is
    /// replaced by the task's id as a quoted string.
    pub open_task: Option<&'static str>,
}

/// Whether `value` is one path component the bridge passes on: letters,
/// digits and `-_.@`, and never `.` or `..`.
pub fn component(value: &str) -> bool {
    !matches!(value, "" | "." | "..")
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.@".contains(&b))
}

/// The longest path the bridge passes on, in components.
const MAX_COMPONENTS: usize = 8;

impl RuntimeTaskBoard {
    /// What the bridge does with `method path` for the board of the held
    /// task whose own id is `task`; `None` when the board does not allow it.
    pub fn relay(&self, method: &str, path: &str, task: &str) -> Option<Relay> {
        let parts: Vec<_> = path.strip_prefix('/')?.split('/').collect();
        if parts.len() > MAX_COMPONENTS || parts.iter().any(|part| !component(part)) {
            return None;
        }
        self.routes
            .iter()
            .find(|route| route.method == method && matches(route.path, &parts, task))
            .map(|route| route.relay)
    }
}

fn matches(template: &str, parts: &[&str], task: &str) -> bool {
    let Some(template) = template.strip_prefix('/') else {
        return false;
    };
    let mut parts = parts.iter();
    for wanted in template.split('/') {
        if wanted == "**" {
            return true;
        }
        let Some(part) = parts.next() else {
            return false;
        };
        let fits = match wanted {
            "*" => true,
            "{task}" => *part == task,
            names => names.split('|').any(|name| name == *part),
        };
        if !fits {
            return false;
        }
    }
    parts.next().is_none()
}

/// The task board of the runtime named `runtime`, as an agent's endpoint
/// records it; `None` when the name is no runtime's or the runtime declares
/// no board.
pub fn task_board(runtime: &str) -> Option<&'static RuntimeTaskBoard> {
    let kind: RuntimeKind = runtime.parse().ok()?;
    adapter(kind).dashboard()?.task_board
}

#[cfg(test)]
mod tests {
    use super::*;

    const BOARD: RuntimeTaskBoard = RuntimeTaskBoard {
        page: "board",
        routes: &[
            BoardRoute {
                method: "GET",
                path: "/board",
                relay: Relay::Page,
            },
            BoardRoute {
                method: "GET",
                path: "/files/**",
                relay: Relay::Plain,
            },
            BoardRoute {
                method: "GET",
                path: "/api/tasks/*/log|notes",
                relay: Relay::Plain,
            },
            BoardRoute {
                method: "POST",
                path: "/api/tasks/{task}/notes",
                relay: Relay::Plain,
            },
        ],
        scoped: "/api/",
        board_query: "board",
        withheld_query: &["board"],
        session_header: None,
        plugin: "board",
        boards: BoardList {
            list: "boards",
            id: "id",
            current: "current",
        },
        select_board: None,
        open_task: None,
    };

    #[test]
    fn a_route_is_a_method_and_a_path_of_names_wildcards_and_the_held_task() {
        for (method, path) in [
            ("GET", "/board"),
            ("GET", "/files"),
            ("GET", "/files/a"),
            ("GET", "/files/a/b.js"),
            ("GET", "/api/tasks/other/log"),
            ("GET", "/api/tasks/other/notes"),
            ("POST", "/api/tasks/t1/notes"),
        ] {
            assert!(BOARD.relay(method, path, "t1").is_some(), "{method} {path}");
        }
        for (method, path) in [
            ("POST", "/board"),
            ("GET", "/board/more"),
            ("GET", "board"),
            ("GET", "/"),
            ("GET", "/api/tasks/other"),
            ("GET", "/api/tasks/other/log/more"),
            ("GET", "/api/tasks/other/log|notes"),
            ("GET", "/api/tasks/*/log"),
            ("POST", "/api/tasks/other/notes"),
            ("POST", "/api/tasks/{task}/notes"),
            ("GET", "/files/../board"),
            ("GET", "/files//a"),
            ("GET", "/files/a/b/c/d/e/f/g/h"),
        ] {
            assert!(BOARD.relay(method, path, "t1").is_none(), "{method} {path}");
        }
        assert_eq!(BOARD.relay("GET", "/board", "t1"), Some(Relay::Page));
    }

    #[test]
    fn only_a_runtime_that_declares_a_board_has_one() {
        assert!(task_board("hermes").is_some());
        assert!(task_board("openclaw").is_none());
        assert!(task_board("").is_none());
        assert!(task_board("Hermes").is_none());
    }

    /// What a declared board must hold for the bridge's relay to be sound:
    /// checked for every runtime, so a new one cannot declare less.
    #[test]
    fn every_declared_board_is_well_formed() {
        for kind in RuntimeKind::ALL {
            let Some(dashboard) = adapter(kind).dashboard() else {
                continue;
            };
            let Some(board) = dashboard.task_board else {
                continue;
            };
            // The board is served by the dashboard's private socket alone.
            assert!(dashboard.socket.is_some(), "{kind:?}");
            assert!(component(board.page), "{kind:?}");
            // What the bridge's code takes for granted: the boot page's own
            // check of the page name, a header name compared in lower case,
            // and one place for the board and the task in each script.
            assert!(board.page.len() <= 64, "{kind:?}");
            if let Some(header) = board.session_header {
                assert_eq!(header, header.to_ascii_lowercase(), "{kind:?}");
            }
            if let Some(script) = board.select_board {
                assert_eq!(script.matches("BOARD").count(), 1, "{kind:?}");
            }
            if let Some(script) = board.open_task {
                assert_eq!(script.matches("TASK").count(), 1, "{kind:?}");
            }
            assert!(
                board.withheld_query.contains(&board.board_query),
                "{kind:?}"
            );
            assert_eq!(
                board.relay("GET", &format!("/{}", board.page), "t1"),
                Some(Relay::Page),
                "{kind:?}"
            );
            for route in board.routes {
                assert!(route.path.starts_with('/'), "{}", route.path);
                let parts: Vec<_> = route.path[1..].split('/').collect();
                assert!(parts.len() <= MAX_COMPONENTS, "{}", route.path);
                for (at, part) in parts.iter().enumerate() {
                    let last = at + 1 == parts.len();
                    assert!(
                        matches!(*part, "*" | "{task}")
                            || (*part == "**" && last)
                            || part.split('|').all(component),
                        "{}",
                        route.path
                    );
                }
                // Only a read reaches anything but the held task itself.
                assert!(
                    route.method == "GET" || route.path.contains("{task}"),
                    "{} {}",
                    route.method,
                    route.path
                );
                assert!(
                    route.method == "GET" || route.relay == Relay::Plain,
                    "{}",
                    route.path
                );
            }
        }
    }
}
