//! Hermes's Kanban board, a plugin of its dashboard, as the bridge relays it
//! (`crate::runtime::task_board`). Read in Hermes 0.23.2's dashboard.

use crate::runtime::task_board::{BoardList, BoardRoute, Relay, RuntimeTaskBoard};

const fn get(path: &'static str, relay: Relay) -> BoardRoute {
    BoardRoute {
        method: "GET",
        path,
        relay,
    }
}

const fn write(method: &'static str, path: &'static str) -> BoardRoute {
    BoardRoute {
        method,
        path,
        relay: Relay::Plain,
    }
}

pub(super) const TASK_BOARD: RuntimeTaskBoard = RuntimeTaskBoard {
    page: "kanban",
    routes: &[
        get("/kanban", Relay::Page),
        // The board's own API.
        get("/api/plugins/kanban/boards", Relay::Boards),
        get("/api/plugins/kanban/attachments/*", Relay::Download),
        get(
            "/api/plugins/kanban/board|config|diagnostics|home-channels|stats|assignees|model-options|projects|profiles|workflow|orchestration",
            Relay::Plain,
        ),
        get("/api/plugins/kanban/tasks/*", Relay::Plain),
        get("/api/plugins/kanban/tasks/*/attachments|log", Relay::Plain),
        write("PATCH", "/api/plugins/kanban/tasks/{task}"),
        write("POST", "/api/plugins/kanban/tasks/{task}/comments|specify"),
        // What the dashboard's shell asks for before it draws a plugin.
        get("/api/dashboard/plugins", Relay::Plugins),
        get("/api/auth/me", Relay::Plain),
        get("/api/status", Relay::Plain),
        get("/api/profiles", Relay::Plain),
        get("/api/profiles/active", Relay::Plain),
        get("/api/dashboard/theme|themes|font", Relay::Plain),
        get("/favicon.ico", Relay::Plain),
        get(
            "/assets|fonts|fonts-terminal|ds-assets|locales/**",
            Relay::Plain,
        ),
        get(
            "/dashboard-plugins/kanban/dist/index.js|style.css",
            Relay::Plain,
        ),
        get(
            "/dashboard-plugins/@default/kanban/dist/index.js|style.css",
            Relay::Plain,
        ),
    ],
    scoped: "/api/plugins/kanban/",
    board_query: "board",
    withheld_query: &["board", "profile"],
    session_header: Some("x-hermes-session-token"),
    plugin: "kanban",
    boards: BoardList {
        list: "boards",
        id: "slug",
        current: "current",
    },
    // The page reads its board from localStorage, not from its URL.
    select_board: Some("try{localStorage.setItem('hermes.kanban.selectedBoard',BOARD)}catch{}\n"),
    // The page keeps the open task in page state only, with no URL or stored
    // setting for it; each card is a `.hermes-kanban-card` with
    // `data-task-id`. The script taps the card once, so a person who closes
    // the details stays on the board. When no card with that id is drawn
    // within 30 seconds (a filter hides it, or the board is slow), the page
    // stays on the board. `open_task.test.mjs` runs it.
    open_task: Some(include_str!("open_task.js")),
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::task_board::component;

    /// The allowlist as the bridge held it in code before a runtime declared
    /// its board, kept here to show the declared routes allow the same
    /// requests and no other.
    fn before(method: &str, path: &str, task: &str) -> Option<Relay> {
        const API: &str = "/api/plugins/kanban/";
        let parts: Vec<_> = path.strip_prefix('/')?.split('/').collect();
        if parts.len() > 8 || parts.iter().any(|part| !component(part)) {
            return None;
        }
        if let Some(api) = path.strip_prefix(API) {
            return match (method, api.split('/').collect::<Vec<_>>().as_slice()) {
                ("GET", ["boards"]) => Some(Relay::Boards),
                ("GET", ["attachments", _]) => Some(Relay::Download),
                (
                    "GET",
                    [
                        "board" | "config" | "diagnostics" | "home-channels" | "stats"
                        | "assignees" | "model-options" | "projects" | "profiles" | "workflow"
                        | "orchestration",
                    ],
                )
                | ("GET", ["tasks", _])
                | ("GET", ["tasks", _, "attachments" | "log"]) => Some(Relay::Plain),
                ("PATCH", ["tasks", id]) | ("POST", ["tasks", id, "comments" | "specify"])
                    if *id == task =>
                {
                    Some(Relay::Plain)
                }
                _ => None,
            };
        }
        if method != "GET" {
            return None;
        }
        match parts.as_slice() {
            ["kanban"] => Some(Relay::Page),
            ["api", "dashboard", "plugins"] => Some(Relay::Plugins),
            ["api", "auth", "me"]
            | ["api", "status"]
            | ["api", "profiles"]
            | ["api", "profiles", "active"]
            | ["api", "dashboard", "theme" | "themes" | "font"]
            | ["favicon.ico"]
            | [
                "assets" | "fonts" | "fonts-terminal" | "ds-assets" | "locales",
                ..,
            ]
            | [
                "dashboard-plugins",
                "kanban",
                "dist",
                "index.js" | "style.css",
            ] => Some(Relay::Plain),
            [
                "dashboard-plugins",
                profile,
                "kanban",
                "dist",
                "index.js" | "style.css",
            ] if *profile == "@default" => Some(Relay::Plain),
            _ => None,
        }
    }

    #[test]
    fn the_declared_routes_allow_what_the_bridge_allowed_and_no_more() {
        const METHODS: [&str; 5] = ["GET", "POST", "PATCH", "PUT", "DELETE"];
        let mut names: Vec<&str> = TASK_BOARD
            .routes
            .iter()
            .flat_map(|route| route.path[1..].split('/'))
            .flat_map(|part| part.split('|'))
            .filter(|name| !matches!(*name, "*" | "**" | "{task}"))
            .collect();
        names.extend(["t1", "t2", "other", "..", "", "x.y", "{task}", "*"]);
        names.sort_unstable();
        names.dedup();
        let mut paths: Vec<String> = Vec::new();
        // Every path of one or two of the names a route holds, or others.
        for first in &names {
            paths.push(format!("/{first}"));
            for second in &names {
                paths.push(format!("/{first}/{second}"));
            }
        }
        // Every path a route's own words spell, a wildcard filled each way.
        for route in TASK_BOARD.routes {
            let mut spelled = vec![String::new()];
            for part in route.path[1..].split('/') {
                let fills: Vec<&str> = match part {
                    "*" | "{task}" => vec!["t1", "t2", "x.y"],
                    "**" => vec!["a", "a/b", "a/b/c.js"],
                    names => names.split('|').collect(),
                };
                spelled = spelled
                    .iter()
                    .flat_map(|path| fills.iter().map(move |fill| format!("{path}/{fill}")))
                    .collect();
            }
            paths.extend(spelled);
        }
        // And each of those with one component changed, dropped or added.
        for path in paths.clone() {
            let parts: Vec<&str> = path[1..].split('/').collect();
            if parts.len() < 3 {
                continue;
            }
            for at in 0..parts.len() {
                for other in ["other", "t1", "t2", "kanban", "..", ""] {
                    let mut changed = parts.clone();
                    changed[at] = other;
                    paths.push(format!("/{}", changed.join("/")));
                }
                let mut dropped = parts.clone();
                dropped.remove(at);
                paths.push(format!("/{}", dropped.join("/")));
            }
            for more in ["other", "log", "t1", "a/b/c/d/e/f"] {
                paths.push(format!("{path}/{more}"));
            }
        }
        let (mut tried, mut allowed) = (0u64, 0u64);
        for path in &paths {
            for method in METHODS {
                tried += 1;
                let now = TASK_BOARD.relay(method, path, "t1");
                assert_eq!(now, before(method, path, "t1"), "{method} {path}");
                allowed += u64::from(now.is_some());
            }
        }
        // The comparison ran on requests of both kinds.
        assert!(tried > 10_000 && allowed > 100, "{tried} {allowed}");
    }
}
