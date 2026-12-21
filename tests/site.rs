#[test]
fn stable_cheatsheet_lists_app_serve_without_start_or_stop() {
    let page = std::fs::read_to_string("site/cheatsheet.html").unwrap();
    // In v0.6.0 the bridge runs in the foreground. Check command examples
    // in both the entry titles and descriptions, where stop used to appear.
    let commands = page
        .split("<dl")
        .skip(1)
        .filter_map(|list| list.split_once("</dl>"))
        .flat_map(|(list, _)| list.split("<code>").skip(1))
        .filter_map(|code| code.split_once("</code>"))
        .map(|(command, _)| command.trim())
        .collect::<Vec<_>>();

    assert!(commands.contains(&"enclos app serve"));
    for unavailable in ["enclos app start", "enclos app stop"] {
        assert!(!commands.contains(&unavailable), "advertises {unavailable}");
    }
}
