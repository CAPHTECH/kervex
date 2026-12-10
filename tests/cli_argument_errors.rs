use kervex::pal::TestCommandExt;
use std::process::{Command, Output};

fn cli(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_kervex"))
        .args(args)
        .env_remove("KERVEX_TWIN_STATE")
        .env_remove("KERVEX_TWIN_READY_FILE")
        .output_guarded()
        .unwrap()
}

#[test]
fn consolidation_characterizes_cli_argument_errors() {
    for (args, stderr) in [
        (
            &["status", "extra"][..],
            "Error: 'status' takes no arguments\n",
        ),
        (
            &["evolve-core", "--source-dir"][..],
            "Error: missing value for --source-dir\n",
        ),
    ] {
        let output = cli(args);
        assert_eq!(output.status.code(), Some(2));
        assert_eq!(output.stderr, stderr.as_bytes());
        assert!(output.stdout.is_empty());
    }
    let help = cli(&["help"]);
    assert!(help.status.success());
    assert!(help.stderr.is_empty());
    assert!(!help.stdout.is_empty());
    let unknown = cli(&["not-a-kervex-command"]);
    assert_eq!(unknown.status.code(), Some(2));
    assert_eq!(
        unknown.stderr,
        b"Unknown subcommand: 'not-a-kervex-command'\n\n"
    );
    assert_eq!(unknown.stdout, help.stdout);
}
