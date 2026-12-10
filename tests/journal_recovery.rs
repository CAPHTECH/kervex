use kervex::pal::TestCommandExt;
use kervex::journal::{AuditJournal, JournalEvent};
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static SEQ: AtomicU64 = AtomicU64::new(0);
struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "journal-recovery-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}
fn event() -> JournalEvent {
    JournalEvent::SlotRolledBack {
        slot_id: "test".into(),
        from_generation: 2,
        to_generation: 1,
        reason: "test".into(),
    }
}

#[test]
fn audit_open_truncates_only_unterminated_tail() {
    for tail in [b"{\"seq\":".as_slice(), &[0xff, 0xfe], b"{}"] {
        let tmp = Temp::new();
        let journal = AuditJournal::open(&tmp.0).unwrap();
        journal.append(event()).unwrap();
        let path = journal.journal_path();
        let prefix = std::fs::read(path).unwrap();
        std::fs::OpenOptions::new()
            .append(true)
            .open(path)
            .unwrap()
            .write_all(tail)
            .unwrap();
        let repaired = AuditJournal::open(&tmp.0).expect("recover torn tail");
        assert_eq!(std::fs::read(path).unwrap(), prefix);
        assert_eq!(repaired.append(event()).unwrap().seq, 2);
    }
}

#[test]
fn audit_independent_appenders_have_unique_sequences() {
    let tmp = Temp::new();
    let first = AuditJournal::open(&tmp.0).unwrap();
    let second = AuditJournal::open(&tmp.0).unwrap();
    assert_eq!(first.append(event()).unwrap().seq, 1);
    assert_eq!(second.append(event()).unwrap().seq, 2);
    assert_eq!(AuditJournal::reload(&tmp.0).unwrap().len(), 2);
}

#[test]
fn audit_complete_corruption_is_fatal_without_truncation() {
    let tmp = Temp::new();
    let path = tmp.0.join("audit_journal.jsonl");
    for bytes in [b"bad\n".as_slice(), b"bad\n{torn"] {
        std::fs::write(&path, bytes).unwrap();
        let err = AuditJournal::open(&tmp.0)
            .err()
            .expect("complete corruption fatal");
        assert!(err.to_string().contains("complete"), "{err}");
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
    }
}

#[test]
fn audit_process_worker() {
    let Some(dir) = std::env::var_os("JOURNAL_TEST_DIR") else {
        return;
    };
    match std::env::var("JOURNAL_TEST_REJECT").as_deref() {
        Ok("inspect") => {
            assert!(AuditJournal::reload(&dir).is_err());
            return;
        }
        Ok("startup") => {
            assert!(AuditJournal::open(&dir).is_err());
            return;
        }
        _ => {}
    }
    let journal = AuditJournal::open(PathBuf::from(dir)).unwrap();
    if let Some(gate) = std::env::var_os("JOURNAL_TEST_GATE") {
        std::fs::write(
            std::path::Path::new(&gate).with_file_name(format!("ready-{}", std::process::id())),
            b"ready",
        )
        .unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !std::path::Path::new(&gate).exists() {
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }
    for _ in 0..20 {
        journal.append(event()).unwrap();
    }
}

fn worker(dir: &std::path::Path) -> std::process::Command {
    let mut cmd = std::process::Command::new(std::env::current_exe().unwrap());
    cmd.args(["--exact", "audit_process_worker", "--nocapture"])
        .env("JOURNAL_TEST_DIR", dir);
    cmd
}

#[test]
fn audit_separate_process_appenders_are_serialized() {
    let tmp = Temp::new();
    let gate = tmp.0.join("go");
    let mut first = worker(&tmp.0)
        .env("JOURNAL_TEST_GATE", &gate)
        .spawn_guarded()
        .unwrap();
    let mut second = worker(&tmp.0)
        .env("JOURNAL_TEST_GATE", &gate)
        .spawn_guarded()
        .unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while !tmp.0.join(format!("ready-{}", first.id())).exists()
        || !tmp.0.join(format!("ready-{}", second.id())).exists()
    {
        if std::time::Instant::now() >= deadline {
            let _ = first.kill();
            let _ = second.kill();
            let _ = first.wait();
            let _ = second.wait();
            panic!("both appenders must reach the pre-contention gate");
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    std::fs::write(gate, b"go").unwrap();
    assert!(first.wait().unwrap().success());
    assert!(second.wait().unwrap().success());
    let records = AuditJournal::reload(&tmp.0).unwrap().records();
    assert_eq!(records.len(), 40);
    assert!(records
        .iter()
        .enumerate()
        .all(|(i, record)| record.seq == i as u64 + 1));
}

#[test]
fn audit_tail_recovery_reports_discarded_bytes() {
    let tmp = Temp::new();
    std::fs::write(tmp.0.join("audit_journal.jsonl"), b"torn").unwrap();
    let output = worker(&tmp.0).output_guarded().unwrap();
    assert!(output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("recovered torn final line") && stderr.contains("discarded 4 bytes"),
        "{stderr}"
    );
}

#[test]
fn journal_redirection_never_repairs_or_appends_to_external_sentinel() {
    for hard_link in [false, true] {
        let tmp = Temp::new();
        let runtime = tmp.0.join("runtime");
        let sentinel = tmp.0.join("sentinel");
        let bytes = b"unrelated owner file without newline";
        std::fs::write(&sentinel, bytes).unwrap();
        let existing = AuditJournal::open(&runtime).unwrap();
        let path = runtime.join("audit_journal.jsonl");
        if path.exists() {
            std::fs::remove_file(&path).unwrap();
        }
        if hard_link {
            std::fs::hard_link(&sentinel, &path).unwrap();
        } else {
            std::os::unix::fs::symlink(&sentinel, &path).unwrap();
        }
        let startup_rejected = AuditJournal::open(&runtime).is_err();
        let inspection_rejected = AuditJournal::reload(&runtime).is_err();
        let append_rejected = existing.append(event()).is_err();
        assert_eq!(
            std::fs::read(&sentinel).unwrap(),
            bytes,
            "external sentinel changed"
        );
        assert!(startup_rejected && inspection_rejected && append_rejected);
    }
}

#[test]
fn audit_inspection_is_read_only_and_does_not_repair() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = Temp::new();
    let journal = AuditJournal::open(&tmp.0).unwrap();
    journal.append(event()).unwrap();
    let lock = tmp.0.join("audit.lock");
    std::fs::remove_file(&lock).unwrap();
    std::fs::set_permissions(
        journal.journal_path(),
        std::fs::Permissions::from_mode(0o444),
    )
    .unwrap();
    std::fs::set_permissions(&tmp.0, std::fs::Permissions::from_mode(0o555)).unwrap();
    let result = kervex::audit::audit_journal(&tmp.0, None);
    std::fs::set_permissions(&tmp.0, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::set_permissions(
        journal.journal_path(),
        std::fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    assert!(
        result.is_ok(),
        "read-only evidence must be inspectable: {result:?}"
    );
    assert!(!lock.exists());
    let mut bytes = std::fs::read(journal.journal_path()).unwrap();
    bytes.extend_from_slice(b"torn");
    std::fs::write(journal.journal_path(), &bytes).unwrap();
    assert!(
        AuditJournal::reload(&tmp.0).is_err(),
        "inspection must report, not repair, a torn tail"
    );
    assert_eq!(std::fs::read(journal.journal_path()).unwrap(), bytes);
    assert!(!lock.exists());
}

#[test]
fn journal_non_regular_input_is_rejected_without_blocking() {
    for fifo in [false, true] {
        let tmp = Temp::new();
        let path = tmp.0.join("audit_journal.jsonl");
        if fifo {
            assert!(std::process::Command::new("mkfifo")
                .arg(&path)
                .status_guarded()
                .unwrap()
                .success());
        } else {
            std::fs::create_dir(&path).unwrap();
        }
        for mode in ["inspect", "startup"] {
            let mut child = worker(&tmp.0)
                .env("JOURNAL_TEST_REJECT", mode)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn_guarded()
                .unwrap();
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
            loop {
                if let Some(status) = child.try_wait().unwrap() {
                    assert!(
                        status.success(),
                        "{mode} worker must explicitly observe rejection"
                    );
                    break;
                }
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("journal {mode} blocked on non-regular input");
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        }
    }
}

#[test]
fn journal_directory_redirection_is_rejected_on_all_open_paths() {
    let tmp = Temp::new();
    let runtime = tmp.0.join("runtime");
    let external = tmp.0.join("external");
    std::fs::create_dir(&external).unwrap();
    let sentinel = external.join("audit_journal.jsonl");
    std::fs::write(&sentinel, b"unrelated").unwrap();
    let journal = AuditJournal::open(&runtime).unwrap();
    std::fs::rename(&runtime, tmp.0.join("original")).unwrap();
    std::os::unix::fs::symlink(&external, &runtime).unwrap();
    for alias in [
        runtime.clone(),
        runtime.join("."),
        PathBuf::from(format!("{}/", runtime.display())),
    ] {
        assert!(AuditJournal::open(&alias).is_err());
        assert!(AuditJournal::reload(&alias).is_err());
    }
    assert!(journal.append(event()).is_err());
    assert_eq!(std::fs::read(&sentinel).unwrap(), b"unrelated");
    assert!(!external.join("audit.lock").exists());
}
