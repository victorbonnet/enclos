#[test]
fn cheatsheet_lists_app_serve_start_and_stop() {
    let page = std::fs::read_to_string("site/cheatsheet.html").unwrap();
    // From 0.7.0 the bridge also runs as a service. Check command examples
    // in both the entry titles and descriptions, where stop appears.
    let commands = page
        .split("<dl")
        .skip(1)
        .filter_map(|list| list.split_once("</dl>"))
        .flat_map(|(list, _)| list.split("<code>").skip(1))
        .filter_map(|code| code.split_once("</code>"))
        .map(|(command, _)| command.trim())
        .collect::<Vec<_>>();

    for command in ["enclos app serve", "enclos app start", "enclos app stop"] {
        assert!(commands.contains(&command), "does not list {command}");
    }
}
