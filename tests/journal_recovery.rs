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
    let journal = AuditJournal::open(PathBuf::from(dir)).unwrap();
    if let Some(gate) = std::env::var_os("JOURNAL_TEST_GATE") {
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
        .spawn()
        .unwrap();
    let mut second = worker(&tmp.0)
        .env("JOURNAL_TEST_GATE", &gate)
        .spawn()
        .unwrap();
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
    let output = worker(&tmp.0).output().unwrap();
    assert!(output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("recovered torn final line") && stderr.contains("discarded 4 bytes"),
        "{stderr}"
    );
}
