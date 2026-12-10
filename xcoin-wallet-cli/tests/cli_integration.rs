use std::fs;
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
fn create_prints_seed_and_address_and_writes_no_wallet_file() {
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
    assert!(stdout.contains("\"seed\":"));
    assert!(stdout.contains("\"wallet_file_created\": false"));
    assert!(stdout.contains("\"address\": \"xpa1r"));
    assert!(stdout.contains("restore"));
    assert!(!wallet.exists(), "create must not write a wallet file");

    let created = run(&["--file", wallet_text.as_ref(), "create", "--offline"]);
    let (stdout, stderr) = text(&created);
    assert!(created.status.success(), "{stderr}");
    assert!(stdout.contains("BACK UP YOUR SEED"), "{stdout}");
    assert!(stdout.contains("xpa1r"), "{stdout}");
    assert!(stdout.contains("lost forever"), "{stdout}");
    assert!(stdout.contains("No wallet file was created"), "{stdout}");
    assert!(stdout.contains("restore"), "{stdout}");
    assert!(!wallet.exists(), "create must not write a wallet file");
}

#[test]
fn create_warning_is_red_on_a_terminal_and_plain_otherwise() {
    let directory = tempfile::tempdir().unwrap();
    let wallet = directory.path().join("wallet.mmm");
    let wallet_text = wallet.to_string_lossy();

    // Piped and unforced: no escape codes at all.
    let plain = run(&["--file", wallet_text.as_ref(), "create"]);
    let (stdout, stderr) = text(&plain);
    assert!(plain.status.success(), "{stderr}");
    assert!(!stdout.contains('\u{1b}'), "no colour when piped: {stdout:?}");

    // XCOIN_COLOR=1 forces colour even into a pipe.
    let forced = std::process::Command::new(env!("CARGO_BIN_EXE_xcoin-wallet-cli"))
        .args([
            "--file",
            wallet_text.as_ref(),
            "create",
        ])
        .env("XCOIN_COLOR", "1")
        .stdin(Stdio::null())
        .output()
        .expect("run xcoin-wallet-cli");
    let (stdout, stderr) = text(&forced);
    assert!(forced.status.success(), "{stderr}");
    assert!(
        stdout.contains("\u{1b}[1;31m") && stdout.contains("\u{1b}[0m"),
        "the seed block must be bold red: {stdout:?}"
    );
    assert!(
        stdout.contains("\u{1b}[1;33mxpa1r"),
        "the receiving address must be bold yellow: {stdout:?}"
    );

    // NO_COLOR is the explicit opt-out and beats the forced colour.
    let opt_out = std::process::Command::new(env!("CARGO_BIN_EXE_xcoin-wallet-cli"))
        .args([
            "--file",
            wallet_text.as_ref(),
            "create",
        ])
        .env("XCOIN_COLOR", "1")
        .env("NO_COLOR", "1")
        .stdin(Stdio::null())
        .output()
        .expect("run xcoin-wallet-cli");
    let (stdout, stderr) = text(&opt_out);
    assert!(opt_out.status.success(), "{stderr}");
    assert!(!stdout.contains('\u{1b}'), "NO_COLOR must win: {stdout:?}");
}

#[test]
fn create_refuses_no_reveal_because_it_saves_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let wallet = directory.path().join("wallet.mmm");
    let wallet_text = wallet.to_string_lossy();

    let hidden = run(&[
        "--file",
        wallet_text.as_ref(),
        "create",
        "--no-reveal",
    ]);
    let (stdout, stderr) = text(&hidden);
    assert!(!hidden.status.success());
    assert!(stderr.contains("--no-reveal is refused"));
    assert!(stdout.is_empty(), "nothing may be printed on refusal: {stdout:?}");
    assert!(!wallet.exists());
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
fn balance_defaults_to_the_public_explorer_when_no_node_is_configured() {
    let directory = tempfile::tempdir().unwrap();
    let wallet = directory.path().join("wallet.mmm");
    let wallet_text = wallet.to_string_lossy();
    let restored = run(&[
        "--file",
        wallet_text.as_ref(),
        "restore",
        &("ab".repeat(32)),
    ]);
    assert!(restored.status.success(), "{}", restored.status);

    // HOME holds no nex.conf, so the explorer backend must be chosen without being asked.
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_xcoin-wallet-cli"))
        .args([
            "--file",
            wallet_text.as_ref(),
            "--json",
            "balance",
        ])
        .env("HOME", directory.path())
        .stdin(Stdio::null())
        .output()
        .expect("run xcoin-wallet-cli");
    let (stdout, stderr) = text(&output);
    assert!(
        !stderr.contains("nexd RPC") && !stderr.contains("RPC credentials missing"),
        "balance must not fall back to a local node: {stderr}"
    );
    if output.status.success() {
        assert!(stdout.contains("\"spendable\":"), "{stdout}");
        assert!(stdout.contains("\"height\":"), "{stdout}");
    }
}

#[test]
fn node_credentials_still_select_the_local_node() {
    let directory = tempfile::tempdir().unwrap();
    let home = directory.path().join(".xcoin");
    fs::create_dir_all(&home).unwrap();
    fs::write(home.join("nex.conf"), "rpcuser=u\nrpcpassword=p\n").unwrap();
    let wallet = directory.path().join("wallet.mmm");
    let wallet_text = wallet.to_string_lossy();
    let restored = run(&[
        "--file",
        wallet_text.as_ref(),
        "restore",
        &("ab".repeat(32)),
    ]);
    assert!(restored.status.success(), "{}", restored.status);

    let output = std::process::Command::new(env!("CARGO_BIN_EXE_xcoin-wallet-cli"))
        .args([
            "--file",
            wallet_text.as_ref(),
            "--json",
            "balance",
        ])
        .env("HOME", directory.path())
        .stdin(Stdio::null())
        .output()
        .expect("run xcoin-wallet-cli");
    let (stdout, stderr) = text(&output);
    assert!(
        !output.status.success(),
        "a configured node must be used, not the explorer: {stdout}"
    );
    assert!(stderr.contains("nexd RPC"), "{stderr}");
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
