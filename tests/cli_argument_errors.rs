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

#[test]
fn rewrite_and_evolve_core_resolve_the_backend_like_the_repl() {
    let tmp = std::env::temp_dir().join(format!("kervex-backend-resolution-{}", std::process::id()));
    std::fs::create_dir_all(&tmp).unwrap();
    let suite = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(format!("slots/copy_bounded/suite.{}.toml", std::env::consts::ARCH));
    let suite = suite.to_str().unwrap();
    let rewrite = ["rewrite", "--slot", "slot.copy_bounded", "--suite", suite, "--mukoz", "/usr/bin/true"];
    let evolve = ["evolve-core", "--source-dir", ".", "--twin-state", "twin", "--work-dir", "work", "--goal", "g"];
    for base in [&rewrite[..], &evolve[..]] {
        for (extra, configured, expected) in [
            (&[][..], Some("claude"), "backend 'claude' unavailable"),
            (&["--backend", "auto"][..], Some("agy"), "backend 'agy' unavailable"),
            (&["--backend", "claude"][..], Some("agy"), "backend 'claude' unavailable"),
        ] {
            let mut cmd = Command::new(env!("CARGO_BIN_EXE_kervex"));
            cmd.args(base).args(extra).current_dir(&tmp)
                .env_clear().env("HOME", &tmp).env("PATH", "/usr/bin:/bin");
            if let Some(name) = configured {
                cmd.env("KERVEX_BACKEND", name);
            }
            let out = cmd.output_guarded().unwrap();
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.status.code(), Some(2), "{base:?} {extra:?}: {stderr}");
            assert!(stderr.contains(expected), "{base:?} {extra:?}: {stderr}");
        }
    }
    std::fs::remove_dir_all(&tmp).unwrap();
}
