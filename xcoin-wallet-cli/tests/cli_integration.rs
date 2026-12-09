use std::process::{Command, Output, Stdio};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_xcoin-wallet-cli"))
        .args(args)
        .stdin(Stdio::null())
        .output()
        .expect("run xcoin-wallet-cli")
}

fn text(output: &Output) -> (String, String) {
    (
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

#[test]
fn help_lists_wallet_commands() {
    let output = run(&["--help"]);
    let (stdout, stderr) = text(&output);
    assert!(output.status.success(), "{stderr}");
    for command in [
        "create",
        "restore",
        "address",
        "balance",
        "send",
        "backup",
        "restore",
        "card-detect",
        "card-init",
        "card-unlock",
        "card-info",
        "card-reset",
    ] {
        assert!(stdout.contains(command), "missing command {command}");
    }
}

#[test]
fn create_and_address_round_trip() {
    let directory = tempfile::tempdir().unwrap();
    let wallet = directory.path().join("wallet.mmm");
    let wallet_text = wallet.to_string_lossy();

    let created = run(&[
        "--file",
        wallet_text.as_ref(),
        "--json",
        "create",
        "--offline",
    ]);
    let (stdout, stderr) = text(&created);
    assert!(created.status.success(), "{stderr}");
    assert!(stdout.contains("\"seed_disclosed\": false"));
    assert!(stdout.contains("\"address\":"));

    let address = run(&[
        "--file",
        wallet_text.as_ref(),
        "--json",
        "address",
        "--index",
        "0",
    ]);
    let (stdout, stderr) = text(&address);
    assert!(address.status.success(), "{stderr}");
    assert!(stdout.contains("xpa1r"));
}

#[test]
fn restore_ab_seed_matches_cpp_address_vector() {
    let directory = tempfile::tempdir().unwrap();
    let wallet = directory.path().join("restored.mmm");
    let wallet_text = wallet.to_string_lossy();
    let seed = "ab".repeat(32);

    let restored = run(&[
        "--file",
        wallet_text.as_ref(),
        "--json",
        "restore",
        seed.as_str(),
    ]);
    let (stdout, stderr) = text(&restored);
    assert!(restored.status.success(), "{stderr}");
    assert!(stdout.contains("\"restored\": true"));
    assert!(!stdout.contains(&seed));
    assert!(!stderr.contains(&seed));

    let address = run(&[
        "--file",
        wallet_text.as_ref(),
        "--json",
        "address",
        "--index",
        "0",
    ]);
    let (stdout, stderr) = text(&address);
    assert!(address.status.success(), "{stderr}");
    assert!(stdout.contains("xpa1rtunzsrk42eld6whlleze353uq8g9eg4st88zl9n3p86ks7geq54sykmt2m"));
}

#[test]
fn seed_command_never_discloses_secret() {
    let directory = tempfile::tempdir().unwrap();
    let wallet = directory.path().join("wallet.seed");
    std::fs::write(&wallet, "ab".repeat(32)).unwrap();
    let wallet_text = wallet.to_string_lossy();

    let result = run(&["--file", wallet_text.as_ref(), "--json", "seed"]);
    let (stdout, stderr) = text(&result);
    assert!(result.status.success(), "{stderr}");
    assert!(stdout.contains("\"seed_disclosed\": false"));
    assert!(!stdout.contains("abab"));
    assert!(!stderr.contains("abab"));
}
