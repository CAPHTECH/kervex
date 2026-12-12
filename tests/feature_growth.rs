use kervex::agent::{
    AgentBackend, AgentError, BackendCapabilities, BackendHealth, BackendKind, SynthesisRequest,
    SynthesisResponse,
};
use kervex::core::TrustedCore;
use kervex::extend::{
    append_contract_ensures, build_extension_proposal_prompt, parse_feature_extension_spec,
    ContractEnsureSpec, ExtendError,
};
use kervex::gate::{
    parse_suite_metadata, CliMukozDriver, Consistency, Contradiction, CoreClaim,
    DriverCheckOutput, DriverCheckRequest, GateError, GateRequest, MukozDriver, VerificationGate,
};
use kervex::journal::{sha256_hex, JournalEvent};
use kervex::linked::parse_link_manifest;
use kervex::loop_host::{
    decode_line_editor_output, encode_line_editor_input, parse_loop_action,
    read_tty_line_with_editor, rust_line_editor_step, AgentLoopHost, LoopAction, LoopHostConfig, TtyLayout,
    EDITOR_OP_BACKSPACE, EDITOR_OP_CLEAR_LINE, EDITOR_OP_DELETE_FORWARD,
    EDITOR_OP_DELETE_WORD_BACKWARD, EDITOR_OP_END, EDITOR_OP_HOME, EDITOR_OP_INSERT,
    EDITOR_OP_KILL_TO_END, EDITOR_OP_MOVE_LEFT, EDITOR_OP_MOVE_RIGHT,
};
use kervex::overlay::SlotOrigin;
use kervex::pal;
use std::collections::BTreeMap;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
mod common;
use common::find_live_mukoz_bin;

static SEQ: AtomicU64 = AtomicU64::new(0);
static LIVE_LOCK: Mutex<()> = Mutex::new(());

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "kervex-feature-growth-{tag}-{}-{id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn host_line_editor_link_path() -> PathBuf {
    #[cfg(target_arch = "aarch64")]
    {
        repo_root().join("slots/tty_line_editor/link.aarch64.toml")
    }
    #[cfg(target_arch = "x86_64")]
    {
        repo_root().join("slots/tty_line_editor/link.x86_64.toml")
    }
}

const CURSOR_V2_AARCH64_HEX: &str = "e90301aaea0302aa0b0080d21f0400f1400200541f0800f1c00200541f0c00f1\
         200300541f1000f1400300541f1400f1800300541f1800f1e00300541f1c00f1\
         e00300541f2000f1e00300541f2400f120040054220000145f0010f102040054\
         290400914a0400912b0080d21c000014610300b4290400d14a0400d14b0080d2\
         17000014c10200b4290400d1140000143f0002eb420200542904009110000014\
         3f0002ebc20100544a0400d14b0080d20b000014090080d209000014e90302aa\
         07000014090080d20a0080d26b0080d2030000146b0080d2ea0301aa20410aaa\
         00800baac0035fd6";

const CURSOR_V2_X86_64_HEX: &str = "4989f04989d14531d24883ff010f84550000004883ff020f84690000004883ff\
         030f84790000004883ff040f84800000004883ff050f84870000004883ff060f\
         84940000004883ff070f84920000004883ff080f84900000004883ff090f8497\
         000000e99b0000004881fa000400000f838e00000049ffc049ffc141ba010000\
         00e97d0000004885f60f847400000049ffc849ffc941ba02000000e963000000\
         4885f60f845a00000049ffc8e9520000004839d60f834900000049ffc0e94100\
         00004839d60f833800000049ffc941ba02000000e92a0000004531c0e9220000\
         004989d0e91a0000004531c04531c941ba03000000e90900000041ba03000000\
         4989f149c1e11049c1e2204c89c04c09c84c09d0c3";

/// Cursor v2 (with op=9 KILL_TO_END) for every ISA, host ISA first — the order
/// in which `/extend` synthesizes them.
fn cursor_v2_hexes_host_first() -> [&'static str; 2] {
    if cfg!(target_arch = "aarch64") {
        [CURSOR_V2_AARCH64_HEX, CURSOR_V2_X86_64_HEX]
    } else {
        [CURSOR_V2_X86_64_HEX, CURSOR_V2_AARCH64_HEX]
    }
}

/// Accepts every check, except that it fails checks of suites under `fail_under`: with
/// mukoz's `(code, message)` from `fail_with`, else with an outage.
#[derive(Default)]
struct MockShaDriver {
    fail_under: Option<PathBuf>,
    fail_with: Option<(&'static str, &'static str)>,
}

impl MukozDriver for MockShaDriver {
    fn name(&self) -> &str {
        "mock-sha-driver"
    }

    fn platform_probe(&self, _store: &Path) -> Result<String, GateError> {
        Ok("{\"host\":\"mock\"}".to_string())
    }

    fn platform_qualify(&self, isa: &str, _store: &Path) -> Result<String, GateError> {
        Ok(format!("{{\"isa\":\"{isa}\",\"passed\":true}}"))
    }

    fn check(&self, req: &DriverCheckRequest) -> Result<DriverCheckOutput, GateError> {
        if self.fail_under.as_ref().is_some_and(|dir| req.suite.starts_with(dir)) {
            return Err(match self.fail_with {
                Some((code, message)) => GateError::DriverError {
                    op: "check",
                    code: code.to_string(),
                    message: message.to_string(),
                    exit_code: Some(2),
                },
                None => GateError::Protocol(format!("mock outage for {}", req.suite.display())),
            });
        }
        let meta = parse_suite_metadata(&req.suite).ok();
        let link_art = meta
            .as_ref()
            .and_then(|m| m.link_path.as_deref())
            .and_then(|lp| parse_link_manifest(lp).ok())
            .and_then(|lm| lm.modules.into_iter().next().map(|m| m.path));
        let art_path = req
            .artifact
            .clone()
            .or_else(|| req.modules.first().map(|(_, p)| p.clone()))
            .or_else(|| meta.as_ref().and_then(|m| m.artifact_path.clone()))
            .or(link_art)
            .unwrap_or_else(|| req.suite.clone());
        let bytes = std::fs::read(&art_path).unwrap_or_default();
        let (path_str, sha, len, modules) = match common::linked_scope(&req.suite, &req.modules) {
            Some(scope) if req.artifact.is_none() => (
                scope.artifact_path.display().to_string(),
                scope.composite,
                scope.artifact_bytes,
                scope.modules_json,
            ),
            _ => (art_path.display().to_string(), sha256_hex(&bytes), bytes.len(), String::new()),
        };
        let target = if req.suite.to_string_lossy().contains("x86_64") {
            "x86_64/raw/sysv-x86_64/none"
        } else if req.suite.to_string_lossy().contains("aarch64") {
            "aarch64/raw/apple-arm64/none"
        } else {
            pal::target_info().mukoz_routine_target
        };
        let cd = sha256_hex(b"mock-contract");
        let bd = sha256_hex(b"mock-binding");
        let sd = sha256_hex(b"mock-suite");
        let data_json = format!(
            "{{\
              \"run_id\":\"mock-feature-growth\",\
              \"assessment\":{{\
                \"admission\":\"ACCEPT_WITHIN_SCOPE\",\
                \"release_authorized\":false,\
                \"reasons\":[],\
                \"limitations\":[],\
                \"scope\":{{\
                  \"contract\":\"slot.mock\",\
                  \"binding\":\"slot.mock@host\",\
                  \"contract_digest\":\"{cd}\",\
                  \"binding_digest\":\"{bd}\",\
                  \"suite_digest\":\"{sd}\",\
                  \"evaluator\":\"emulated\",\
                  \"target\":\"{target}\",\
                  \"artifact\":{{\"path\":\"{path_str}\",\"digest\":\"{sha}\",\"bytes\":{len}}},\
                  \"modules\":[{modules}],\
                  \"input_summary\":{{\"input.src\":{{\"type\":\"bytes\",\"len_max\":4104}}}},\
                  \"cases_planned\":64,\
                  \"cases_completed\":64,\
                  \"cases_failed\":0,\
                  \"cases_skipped\":0\
                }}\
              }},\
              \"claims\":[],\
              \"findings\":[]\
            }}"
        );
        Ok(DriverCheckOutput {
            exit_code: Some(0),
            raw_stdout: data_json.clone(),
            data_json,
        })
    }

    fn show(&self, id: &str, _disasm: bool, _store: &Path) -> Result<String, GateError> {
        Ok(format!("{{\"id\":\"{id}\"}}"))
    }

    fn shrink(&self, id: &str, _budget: Option<usize>, _store: &Path) -> Result<String, GateError> {
        Ok(format!("{{\"id\":\"{id}\",\"shrunk\":true}}"))
    }

    fn replay(
        &self,
        id: &str,
        _artifact: Option<&Path>,
        _store: &Path,
    ) -> Result<String, GateError> {
        Ok(format!("{{\"id\":\"{id}\",\"passed\":true}}"))
    }

    fn sfi_check(&self, _artifact: &Path, _profile: Option<&str>) -> Result<String, GateError> {
        Ok("{\"allowed\":true}".to_string())
    }
}

struct ScriptedExtendBackend {
    responses: Arc<Mutex<Vec<String>>>,
}

impl ScriptedExtendBackend {
    fn new(responses: Vec<String>) -> Self {
        Self {
            responses: Arc::new(Mutex::new(responses)),
        }
    }
}

impl AgentBackend for ScriptedExtendBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::CodexAppServer
    }

    fn name(&self) -> &'static str {
        "scripted-extend"
    }

    fn capabilities(&self) -> BackendCapabilities {
        BackendCapabilities {
            supports_streaming: false,
            supports_sessions: false,
            protocol: "mock".to_string(),
        }
    }

    fn probe(&self) -> BackendHealth {
        BackendHealth {
            available: true,
            binary_path: None,
            detail: "mock".to_string(),
        }
    }

    fn synthesize(&self, _req: &SynthesisRequest) -> Result<SynthesisResponse, AgentError> {
        let mut q = self.responses.lock().unwrap();
        let text = if q.is_empty() {
            "empty".to_string()
        } else {
            q.remove(0)
        };
        Ok(SynthesisResponse {
            backend_kind: BackendKind::CodexAppServer,
            session_id: None,
            proposed_summary: text.clone(),
            artifact_bytes: None,
            artifact_path: None,
            raw_output: text,
            metadata: BTreeMap::new(),
        })
    }
}

#[test]
fn offline_tty_line_editor_native_step_matches_rust_across_all_ops() {
    let manifest =
        parse_link_manifest(&host_line_editor_link_path()).expect("parse tty.line_editor link");
    let assembly = common::load_accepted_linked(&manifest, &common::TTY_LINE_EDITOR);

    let cases: &[(Vec<char>, usize, u8, u32)] = &[
        (vec![], 0, EDITOR_OP_INSERT, 'あ' as u32),
        (vec!['あ', 'い'], 1, EDITOR_OP_INSERT, 'X' as u32),
        (vec!['あ', 'い'], 1, EDITOR_OP_INSERT, '😀' as u32),
        (vec!['あ', 'い'], 0, EDITOR_OP_BACKSPACE, 0),
        (vec!['あ', 'X', 'い'], 2, EDITOR_OP_BACKSPACE, 0),
        (vec!['あ', 'い'], 2, EDITOR_OP_MOVE_LEFT, 0),
        (vec!['あ', 'い'], 0, EDITOR_OP_MOVE_LEFT, 0),
        (vec!['あ', 'い'], 0, EDITOR_OP_MOVE_RIGHT, 0),
        (vec!['あ', 'い'], 2, EDITOR_OP_MOVE_RIGHT, 0),
        (vec!['あ', 'X', 'い'], 1, EDITOR_OP_DELETE_FORWARD, 0),
        (vec!['あ', 'い'], 2, EDITOR_OP_DELETE_FORWARD, 0),
        (vec!['あ', 'い', 'う'], 2, EDITOR_OP_HOME, 0),
        (vec!['あ', 'い', 'う'], 1, EDITOR_OP_END, 0),
        (vec!['あ', 'い', 'う'], 2, EDITOR_OP_CLEAR_LINE, 0),
        (vec!['あ', 'い'], 1, EDITOR_OP_KILL_TO_END, 0),
        (vec!['a', ' ', 'b'], 3, EDITOR_OP_DELETE_WORD_BACKWARD, 0),
    ];

    for &(ref chars, cursor, op, arg) in cases {
        let in_buf = encode_line_editor_input(chars, cursor, op, arg);
        let mut out_buf = vec![0xA5u8; 64];
        let ret = unsafe {
            assembly.call_slot_entry("main.step", &in_buf, &mut out_buf, 500)
        }
        .expect("native main.step");
        assert!(ret >= 8, "expected success length, got {ret}");
        let (nat_chars, nat_cursor, _) =
            decode_line_editor_output(&out_buf[..ret as usize]).expect("decode native frame");
        let (rust_chars, rust_cursor) = rust_line_editor_step(chars, cursor, op, arg);
        assert_eq!(nat_chars, rust_chars, "op={op} cursor={cursor}");
        assert_eq!(nat_cursor, rust_cursor, "op={op} cursor={cursor}");
    }

    // Invalid lengths & insufficient out_cap must return -1 and leave dst untouched.
    for bad in [vec![], vec![1, 0, 0, 0], vec![3, 0, 5, 0, 0, 0, 0, 0, 0x41, 0, 0, 0]] {
        let mut dst = vec![0x5Au8; 32];
        let ret =
            unsafe { assembly.call_slot_entry("main.step", &bad, &mut dst, 500) }
                .expect("bad packet returns cleanly");
        assert_eq!(ret, -1);
        assert!(dst.iter().all(|&b| b == 0x5A));
    }

    let valid = encode_line_editor_input(&['あ', 'い'], 1, EDITOR_OP_INSERT, 'X' as u32);
    let mut tiny_dst = vec![0x3Cu8; 16]; // needs 20 bytes
    let ret = unsafe {
        assembly.call_slot_entry("main.step", &valid, &mut tiny_dst, 500)
    }
    .expect("short dst returns cleanly");
    assert_eq!(ret, -1);
    assert!(tiny_dst.iter().all(|&b| b == 0x3C));

    // Beyond the 4104 input bytes the check exercised: refused, never run or truncated.
    let mut long = encode_line_editor_input(&[], 0, EDITOR_OP_HOME, 0);
    long.resize(4105, 0);
    let mut dst = vec![0x7Eu8; 8192];
    assert!(unsafe { assembly.call_slot_entry("main.step", &long, &mut dst, 500) }.is_err());
    assert!(dst.iter().all(|&b| b == 0x7E));
}

#[test]
fn offline_thin_io_shell_supports_arrows_midline_cjk_home_end_delete_and_fallback() {
    let dir = TempDirGuard::new("thin-shell-arrows");
    let slots_dir = repo_root().join("slots");
    let core = TrustedCore::new(dir.path().join("state")).expect("core");
    let gate = VerificationGate::from_driver(MockShaDriver::default());
    let cfg = LoopHostConfig::new(&slots_dir, dir.path().join("store"), dir.path().join("work"))
        .auto_load(true);
    let mut host = AgentLoopHost::new(core, gate, cfg).expect("init host");

    // 1. "あいう" -> Left x2 (\x1b[D\x1bOD) -> insert 'X' -> "あXいう"
    //    -> Left (\x1b[D) -> Backspace (deletes 'X'?! wait: cursor after 'X' is 2 -> Left makes 1 ('あ'|'Xいう') -> Backspace deletes 'あ' -> "Xいう")
    //    Let's do a crystal-clear sequence:
    //    "あいう" + Left x2 -> insert 'X' ("あXいう", cursor=2) + Right -> Delete ('う' deleted -> "あXい", cursor=2)
    //    + Home (\x1b[H) + '!' -> "!あXい" + End (\x1b[F) + "Z\r" -> "!あXいZ"
    let mut seq = "あいう".as_bytes().to_vec();
    seq.extend_from_slice(b"\x1b[D\x1bOD"); // Left x2 (CSI D + SS3 D)
    seq.push(b'X'); // insert 'X' -> "あXいう", cursor 2
    seq.extend_from_slice(b"\x1bOC"); // Right (SS3 C) -> cursor 3 ('い'|'う')
    seq.extend_from_slice(b"\x1b[3~"); // Delete -> deletes 'う' -> "あXい"
    seq.extend_from_slice(b"\x1b[H"); // Home -> cursor 0
    seq.push(b'!'); // insert '!' -> "!あXい"
    seq.extend_from_slice(b"\x1b[F"); // End -> cursor 4
    seq.extend_from_slice(b"Z\r");

    let mut out = Vec::new();
    let line = read_tty_line_with_editor(&mut Cursor::new(seq), &mut out, &mut host, TtyLayout::UNWRAPPED)
        .expect("read edited line")
        .expect("some line");
    assert_eq!(line, "!あXいZ");
    assert!(
        host.catalog()
            .get("tty.line_editor")
            .unwrap()
            .stats
            .dispatches
            > 0,
        "native tty.line_editor should be dispatched during REPL editing"
    );

    // 2. Ctrl-A + insert + Ctrl-E + mid-line Ctrl-U
    let mut seq2 = b"abc\x01!\x05?\r".to_vec(); // Home '!' End '?' -> "!abc?"
    let mut out2 = Vec::new();
    let line2 = read_tty_line_with_editor(&mut Cursor::new(&mut seq2), &mut out2, &mut host, TtyLayout::UNWRAPPED)
        .expect("ctrl-a ctrl-e")
        .expect("some line2");
    assert_eq!(line2, "!abc?");

    // 3. Safe Rust fallback works identically when auto_load is false (unloaded slot).
    let dir2 = TempDirGuard::new("thin-shell-fallback");
    let core2 = TrustedCore::new(dir2.path().join("state")).expect("core2");
    let gate2 = VerificationGate::from_driver(MockShaDriver::default());
    let cfg2 = LoopHostConfig::new(&slots_dir, dir2.path().join("store"), dir2.path().join("work"));
    let mut fallback_host = AgentLoopHost::new(core2, gate2, cfg2).expect("fallback host");
    let mut fallback_in = "日本語".as_bytes().to_vec();
    fallback_in.extend_from_slice(b"\x1b[D\x7f!\r"); // Left 1 (before '語') -> BS deletes '本' -> insert '!' -> "日!語"
    let mut fallback_out = Vec::new();
    let line3 =
        read_tty_line_with_editor(&mut Cursor::new(fallback_in), &mut fallback_out, &mut fallback_host, TtyLayout::UNWRAPPED)
            .expect("fallback line")
            .expect("some line3");
    assert_eq!(line3, "日!語");
    assert_eq!(
        fallback_host
            .catalog()
            .get("tty.line_editor")
            .unwrap()
            .stats
            .dispatches,
        0
    );

    // The seed slot successfully returns the input line and cursor for Ctrl-W.
    let chars: Vec<char> = "one two  rest".chars().collect();
    let cursor = 9;
    let slot_id = "tty.line_editor";
    let dispatches = host.catalog().get(slot_id).unwrap().stats.dispatches;
    assert_eq!(
        host.resolve_line_editor_step(&chars, cursor, EDITOR_OP_DELETE_WORD_BACKWARD, 0),
        (chars, cursor)
    );
    assert_eq!(
        host.catalog().get(slot_id).unwrap().stats.dispatches,
        dispatches + 1
    );

    // With no loaded slot, Ctrl-W is the seed's no-op too: only `/extend` adds op 10.
    let input = b"one two  rest\x1b[D\x1b[D\x1b[D\x1b[D\x17!\r";
    let mut out = Vec::new();
    let line = read_tty_line_with_editor(
        &mut Cursor::new(input),
        &mut out,
        &mut fallback_host,
        TtyLayout::UNWRAPPED,
    )
    .expect("ctrl-w");
    assert_eq!(line.as_deref(), Some("one two  !rest"));
}

#[test]
fn offline_monotonic_extend_guards_and_action_parsing() {
    let dir = TempDirGuard::new("monotonic-guards");
    let contract_path = dir.path().join("contract.toml");
    let original = "\
schema = \"mukoz.contract/1\"\n\
id = \"demo.slot\"\n\
boundary = \"routine\"\n\
\n\
[inputs]\n\
x = \"bv64\"\n\
\n\
[results]\n\
y = \"bv64\"\n\
\n\
[[ensures]]\n\
id = \"existing_prop\"\n\
expr = \"result.y == input.x\"\n\
\n\
[effects]\n\
allow = []\n\
\n\
[termination]\n\
kind = \"must_return\"\n";
    std::fs::write(&contract_path, original).unwrap();

    // Duplicate ID must fail closed without touching file.
    let dup = append_contract_ensures(
        &contract_path,
        &[ContractEnsureSpec {
            id: "existing_prop".into(),
            expr: "true".into(),
        }],
    );
    assert!(matches!(dup, Err(ExtendError::DuplicateEnsureId(_))));
    assert_eq!(std::fs::read_to_string(&contract_path).unwrap(), original);

    // Invalid ID or newline in expr must fail closed without touching file.
    let bad_id = append_contract_ensures(
        &contract_path,
        &[ContractEnsureSpec {
            id: "bad id!".into(),
            expr: "true".into(),
        }],
    );
    assert!(matches!(bad_id, Err(ExtendError::InvalidEnsure(_))));
    let bad_expr = append_contract_ensures(
        &contract_path,
        &[ContractEnsureSpec {
            id: "ok_id".into(),
            expr: "true\n[effects]".into(),
        }],
    );
    assert!(matches!(bad_expr, Err(ExtendError::InvalidEnsure(_))));
    assert_eq!(std::fs::read_to_string(&contract_path).unwrap(), original);

    // Valid append strictly preserves original bytes as exact prefix.
    let added = append_contract_ensures(
        &contract_path,
        &[ContractEnsureSpec {
            id: "extra_prop".into(),
            expr: "result.y == input.x".into(),
        }],
    )
    .expect("append valid ensures");
    assert_eq!(added, 1);
    let updated = std::fs::read(&contract_path).unwrap();
    assert!(updated.starts_with(original.as_bytes()));
    let updated_str = String::from_utf8(updated).unwrap();
    assert!(updated_str.contains("id = \"extra_prop\""));

    // Parse KERVEX_EXTEND & KERVEX_ACTION extend routing.
    assert!(matches!(
        parse_feature_extension_spec("no json"),
        Err(ExtendError::InvalidProposal(_))
    ));
    assert!(matches!(
        parse_feature_extension_spec("KERVEX_EXTEND: {\"module\":\"cursor\"}"),
        Err(ExtendError::EmptyProposal)
    ));
    let parsed_spec = parse_feature_extension_spec(
        "KERVEX_EXTEND: {\"module\":\"cursor\",\"ensures\":[{\"id\":\"op_kill_to_end\",\"expr\":\"true\"}],\"suite_values\":{\"op\":[\"9\"]}}",
    )
    .expect("parse KERVEX_EXTEND");
    assert_eq!(parsed_spec.module_name.as_deref(), Some("cursor"));
    assert_eq!(parsed_spec.module_ensures.len(), 1);
    assert_eq!(
        parsed_spec.module_suite_values.get("op"),
        Some(&vec!["9".to_string()])
    );

    assert_eq!(
        parse_loop_action(
            "KERVEX_ACTION: {\"action\":\"extend\",\"slot_id\":\"tty.line_editor\",\"module\":\"cursor\",\"objective\":\"add ctrl-k\"}"
        ),
        LoopAction::Extend {
            slot_id: "tty.line_editor".into(),
            module_name: Some("cursor".into()),
            objective: "add ctrl-k".into(),
            verify_input: None,
        }
    );

    let prompt_host = AgentLoopHost::new(
        TrustedCore::with_backend(
            dir.path().join("prompt-state"),
            Box::new(ScriptedExtendBackend::new(Vec::new())),
        )
        .unwrap(),
        VerificationGate::from_driver(MockShaDriver::default()),
        LoopHostConfig::new(repo_root().join("slots"), dir.path().join("store"), dir.path().join("work")),
    )
    .expect("init host for prompt check");
    let slot = prompt_host
        .catalog()
        .get("tty.line_editor")
        .expect("tty.line_editor slot");
    let prompt = build_extension_proposal_prompt(slot, Some("cursor"), "add Ctrl-K");
    assert!(prompt.contains("do NOT run tools to scan the repository"));
    assert!(prompt.contains("KERVEX_EXTEND JSON object directly"));
}

#[test]
fn offline_extend_rejects_proposals_it_cannot_apply_as_requested() {
    let dir = TempDirGuard::new("extend-reject");
    let user_slots_dir = dir.path().join("user_slots");
    std::fs::create_dir_all(&user_slots_dir).unwrap();
    let backend = ScriptedExtendBackend::new(vec![
        // Operator pins `cursor`; the proposal must not retarget `main`.
        r#"KERVEX_EXTEND: {"module":"main","ensures":[{"id":"x","expr":"true"}]}"#.to_string(),
        // Standalone slot: module-level clauses would have nowhere to go.
        r#"KERVEX_EXTEND: {"module":"m","ensures":[{"id":"x","expr":"true"}]}"#.to_string(),
    ]);
    let core = TrustedCore::with_backend(dir.path().join("state"), Box::new(backend)).unwrap();
    let mut host = AgentLoopHost::new(
        core,
        VerificationGate::from_driver(MockShaDriver::default()),
        LoopHostConfig::new(&user_slots_dir, dir.path().join("store"), dir.path().join("work"))
            .with_seed_slots(Some(repo_root().join("slots")))
            .user_slots_dir(&user_slots_dir),
    )
    .expect("init host");

    let rep = host.handle_line("/extend tty.line_editor --module cursor add Ctrl-K");
    assert!(!rep.ok);
    assert!(rep.output.contains("operator requested 'cursor'"), "{}", rep.output);

    let rep = host.handle_line("/extend slot.copy_bounded grow");
    assert!(!rep.ok);
    assert!(rep.output.contains("require a linked slot"), "{}", rep.output);

    assert_eq!(std::fs::read_dir(&user_slots_dir).unwrap().count(), 0);
}

#[test]
fn live_mukoz_tty_line_editor_verifies_both_isas_and_extends_ctrl_k_live() {
    let _guard = LIVE_LOCK.lock().unwrap();
    let mukoz = find_live_mukoz_bin().expect("configured MUKOZ_BIN must resolve");

    let dir = TempDirGuard::new("live-extend");
    let store_dir = dir.path().join("store");
    let work_dir = dir.path().join("work");
    let user_slots_dir = dir.path().join("user_slots");
    std::fs::create_dir_all(&user_slots_dir).unwrap();

    let seed_slots = repo_root().join("slots");
    let gate = VerificationGate::with_cli(CliMukozDriver::with_binary(&mukoz));
    gate.ensure_qualified("aarch64", &store_dir)
        .expect("qualify aarch64");
    gate.ensure_qualified("x86_64", &store_dir)
        .expect("qualify x86_64");

    // 1. Verify all 4 seed suites (AArch64 + x86-64 leaf + linked) pass real mukoz check --gate.
    for rel in [
        "tty_line_editor/cursor/suite.aarch64.toml",
        "tty_line_editor/cursor/suite.x86_64.toml",
        "tty_line_editor/suite.aarch64.toml",
        "tty_line_editor/suite.x86_64.toml",
    ] {
        let rep = gate
            .verify_candidate(&GateRequest::new(seed_slots.join(rel), &store_dir))
            .unwrap_or_else(|e| panic!("seed suite {rel} must pass mukoz: {e}"));
        assert_eq!(rep.scope.cases_skipped, 0, "{rel} skipped cases");
    }

    // Snapshot Seed contract & cursor binary SHA-256 to prove Seed stays untouched.
    let seed_cursor_contract_sha =
        sha256_hex(&std::fs::read(seed_slots.join("tty_line_editor/cursor/contract.toml")).unwrap());
    let seed_root_contract_sha =
        sha256_hex(&std::fs::read(seed_slots.join("tty_line_editor/contract.toml")).unwrap());

    // 2. First confirm fail-closed denial: if agent emits cursor v1 (without op=9),
    //    real mukoz REJECTs the extended contract and leaves User Layer untouched.
    let v1_cursor_path = if cfg!(target_arch = "aarch64") {
        seed_slots.join("tty_line_editor/bindings/macos-aarch64/cursor.bin")
    } else {
        seed_slots.join("tty_line_editor/bindings/linux-x86_64/cursor.bin")
    };
    let v1_hex = std::fs::read(&v1_cursor_path)
        .unwrap()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();

    let extend_proposal = r#"KERVEX_EXTEND: {
      "module": "cursor",
      "root_ensures": [{
        "id": "op_kill_to_end_step",
        "expr": "ite(ult(len(input.src), bv64(8)), true, ite((((len(input.src) - bv64(8)) & bv64(3)) != bv64(0)), true, ite(ugt(zext(u16le(input.src, bv64(2)), 64), lshr(len(input.src) - bv64(8), bv64(2))), true, ite(input.src[bv64(0)] != bv8(9), true, ite(ugt(bv64(8) + zext(u16le(input.src, bv64(2)), 64) * bv64(4), len(before.dst)), result.written == bv64(0xffffffffffffffff) and after.dst == before.dst, result.written == bv64(8) + zext(u16le(input.src, bv64(2)), 64) * bv64(4) and zext(u16le(after.dst, bv64(0)), 64) == zext(u16le(input.src, bv64(2)), 64) and zext(u16le(after.dst, bv64(2)), 64) == zext(u16le(input.src, bv64(2)), 64) and after.dst[bv64(4)] == bv8(3) and slice(after.dst, bv64(5), bv64(3)) == hex\"000000\" and slice(after.dst, bv64(8), zext(u16le(input.src, bv64(2)), 64) * bv64(4)) == slice(input.src, bv64(8), zext(u16le(input.src, bv64(2)), 64) * bv64(4)) and slice(after.dst, bv64(8) + zext(u16le(input.src, bv64(2)), 64) * bv64(4), len(before.dst) - (bv64(8) + zext(u16le(input.src, bv64(2)), 64) * bv64(4))) == slice(before.dst, bv64(8) + zext(u16le(input.src, bv64(2)), 64) * bv64(4), len(before.dst) - (bv64(8) + zext(u16le(input.src, bv64(2)), 64) * bv64(4))))))))"
      }],
      "module_ensures": [{
        "id": "op_kill_to_end",
        "expr": "ite(input.op == bv64(9), result.plan == (input.cursor | shl(input.cursor, bv64(16)) | shl(bv64(3), bv64(32))), true)"
      }],
      "root_suite_values": {
        "src": [
          "09000000000000004230000044300000",
          "0900010000000000423000004430000046300000",
          "0900030000000000423000004430000046300000"
        ]
      },
      "module_suite_values": {
        "op": ["9"]
      }
    }"#;

    let deny_backend = ScriptedExtendBackend::new(vec![
        extend_proposal.to_string(),
        format!("KERVEX_ARTIFACT_HEX: {v1_hex}"),
    ]);
    let core_deny = TrustedCore::with_backend(dir.path().join("state_deny"), Box::new(deny_backend))
        .expect("core deny");
    let mut host_deny = AgentLoopHost::new(
        core_deny,
        VerificationGate::with_cli(CliMukozDriver::with_binary(&mukoz)),
        LoopHostConfig::new(&user_slots_dir, &store_dir, &work_dir)
            .with_seed_slots(Some(seed_slots.clone()))
            .user_slots_dir(&user_slots_dir)
            .max_iterations(1),
    )
    .expect("host deny");
    let deny_rep = host_deny.handle_line("/extend tty.line_editor --module cursor add Ctrl-K");
    assert!(!deny_rep.ok, "v1 cursor without op=9 must fail mukoz extend gate: {deny_rep:?}");
    assert!(
        !user_slots_dir.join("tty_line_editor").exists(),
        "denied extend must never materialize into User Layer"
    );

    // 3. Now run live REPL with auto_load(true) + scripted v2 cursor binary:
    //    Confirm Ctrl-K is a no-op BEFORE /extend, then run /extend, then Ctrl-K works LIVE!
    let pass_backend = ScriptedExtendBackend::new(vec![
        extend_proposal.to_string(),
        format!("KERVEX_ARTIFACT_HEX: {}", cursor_v2_hexes_host_first()[0]),
        format!("KERVEX_ARTIFACT_HEX: {}", cursor_v2_hexes_host_first()[1]),
    ]);
    let core =
        TrustedCore::with_backend(dir.path().join("state"), Box::new(pass_backend)).expect("core");
    let mut host = AgentLoopHost::new(
        core,
        VerificationGate::with_cli(CliMukozDriver::with_binary(&mukoz)),
        LoopHostConfig::new(&user_slots_dir, &store_dir, &work_dir)
            .with_seed_slots(Some(seed_slots.clone()))
            .user_slots_dir(&user_slots_dir)
            .max_iterations(1)
            .auto_load(true),
    )
    .expect("init live host with auto_load");

    // Before /extend: arrow-key editing works natively, Ctrl-K is a no-op.
    let mut before_in = "あいXYZ".as_bytes().to_vec();
    before_in.extend_from_slice(b"\x1b[D\x1b[D\x0b\r"); // Left x2 (between X and Y) + Ctrl-K + Enter
    let mut out_before = Vec::new();
    let line_before =
        read_tty_line_with_editor(&mut Cursor::new(before_in), &mut out_before, &mut host, TtyLayout::UNWRAPPED)
            .expect("before extend")
            .expect("some line before");
    assert_eq!(line_before, "あいXYZ", "seed op=9 must be no-op before extend");

    // Execute /extend via REPL command -> verifies leaf + monitored linked suite via real mukoz,
    // commits CoW to UserOverride, reloads catalog, and hot-swaps `cursor` in place!
    let rep = host.handle_line("/extend tty.line_editor --module cursor add Ctrl-K kill-to-end");
    assert!(rep.ok, "expected live /extend success, got: {rep:?}");
    assert!(rep.output.contains("[EXTENDED]"), "{}", rep.output);
    assert_eq!(
        host.catalog().get("tty.line_editor").unwrap().origin,
        SlotOrigin::UserOverride
    );

    // The contracts are shared across ISAs, so every ISA build in the committed
    // slot must carry the new cursor and pass its own suites under real mukoz.
    let user_slot = user_slots_dir.join("tty_line_editor");
    for (bin, hex) in [
        ("bindings/macos-aarch64/cursor.bin", CURSOR_V2_AARCH64_HEX),
        ("bindings/linux-x86_64/cursor.bin", CURSOR_V2_X86_64_HEX),
    ] {
        let bytes = std::fs::read(user_slot.join(bin)).unwrap();
        let actual: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(actual, hex, "{bin} must be the verified v2 cursor");
    }
    for rel in [
        "cursor/suite.aarch64.toml",
        "cursor/suite.x86_64.toml",
        "suite.aarch64.toml",
        "suite.x86_64.toml",
    ] {
        let rep = gate
            .verify_candidate(&GateRequest::new(user_slot.join(rel), &store_dir))
            .unwrap_or_else(|e| panic!("extended user-layer suite {rel} must pass mukoz: {e}"));
        assert_eq!(rep.scope.cases_skipped, 0, "{rel} skipped cases");
    }

    // Zero restart! Feed exact same "あいXYZ" + Left x2 + Ctrl-K + Return into the SAME host.
    let mut after_in = "あいXYZ".as_bytes().to_vec();
    after_in.extend_from_slice(b"\x1b[D\x1b[D\x0b\r");
    let mut out_after = Vec::new();
    let line_after =
        read_tty_line_with_editor(&mut Cursor::new(after_in), &mut out_after, &mut host, TtyLayout::UNWRAPPED)
            .expect("after extend")
            .expect("some line after");
    assert_eq!(
        line_after, "あいX",
        "hot-swapped cursor module must immediately support Ctrl-K kill-to-end without restart"
    );

    // Seed files must be byte-for-byte untouched.
    assert_eq!(
        sha256_hex(&std::fs::read(seed_slots.join("tty_line_editor/cursor/contract.toml")).unwrap()),
        seed_cursor_contract_sha
    );
    assert_eq!(
        sha256_hex(&std::fs::read(seed_slots.join("tty_line_editor/contract.toml")).unwrap()),
        seed_root_contract_sha
    );
}

#[test]
fn chaos_extension_spec_parser_recovers_past_placeholders_and_noise() {
    let prose_then_valid = r#"Sure, I'll respond with KERVEX_EXTEND: {...} using the schema below.
```json
{"not_valid_extend_payload": true}
```
KERVEX_EXTEND: {"module":"cursor","module_ensures":[{"id":"op_kill_to_end","expr":"true"}],"module_suite_values":{"op":["9"]}}"#;
    let parsed = parse_feature_extension_spec(prose_then_valid)
        .expect("must skip prose placeholder and pick valid KERVEX_EXTEND");
    assert_eq!(parsed.module_name.as_deref(), Some("cursor"));
    assert_eq!(parsed.module_ensures.len(), 1);
    assert_eq!(parsed.module_ensures[0].id, "op_kill_to_end");

    let fenced_second = "```json\n{bad json\n```\n```json\n{\"module\":\"cursor\",\"ensures\":[{\"id\":\"op_new\",\"expr\":\"true\"}]}\n```";
    let parsed_fence = parse_feature_extension_spec(fenced_second)
        .expect("must recover valid later fenced JSON block");
    assert_eq!(parsed_fence.module_ensures[0].id, "op_new");

    let placeholder_only = "See KERVEX_EXTEND: {...} for details.";
    assert!(matches!(
        parse_feature_extension_spec(placeholder_only),
        Err(ExtendError::InvalidProposal(ref m)) if m.contains("malformed KERVEX_EXTEND JSON")
    ));

    // A decline wins over a proposal in the same response (fail closed); a mid-line
    // mention is prose, not a decline.
    assert!(matches!(
        parse_feature_extension_spec(&format!("{prose_then_valid}\nKERVEX_EXTEND_CONFLICT: ens at 0x1: r")),
        Err(ExtendError::ProposalDeclined(ref c)) if c == "ens at 0x1: r"
    ));
    assert!(parse_feature_extension_spec(&format!("{prose_then_valid} KERVEX_EXTEND_CONFLICT: no")).is_ok());
}

type ScriptedTurnQueue = Arc<Mutex<Vec<(Option<String>, String)>>>;

struct RecordingExtendBackend {
    responses: ScriptedTurnQueue,
    seen_requests: Arc<Mutex<Vec<SynthesisRequest>>>,
}

impl AgentBackend for RecordingExtendBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::CodexAppServer
    }

    fn name(&self) -> &'static str {
        "recording-extend"
    }

    fn capabilities(&self) -> BackendCapabilities {
        BackendCapabilities {
            supports_streaming: false,
            supports_sessions: true,
            protocol: "mock".to_string(),
        }
    }

    fn probe(&self) -> BackendHealth {
        BackendHealth {
            available: true,
            binary_path: None,
            detail: "mock".to_string(),
        }
    }

    fn synthesize(&self, req: &SynthesisRequest) -> Result<SynthesisResponse, AgentError> {
        self.seen_requests.lock().unwrap().push(req.clone());
        let mut q = self.responses.lock().unwrap();
        let (sid, text) = if q.is_empty() {
            (None, "empty".to_string())
        } else {
            q.remove(0)
        };
        Ok(SynthesisResponse {
            backend_kind: BackendKind::CodexAppServer,
            session_id: sid,
            proposed_summary: text.clone(),
            artifact_bytes: None,
            artifact_path: None,
            raw_output: text,
            metadata: BTreeMap::new(),
        })
    }
}

/// The seed `copy_bounded` binaries for every ISA, host ISA first.
fn copy_bounded_hexes_host_first() -> [String; 2] {
    let hex = |isa_dir: &str| -> String {
        std::fs::read(repo_root().join(format!("slots/copy_bounded/bindings/{isa_dir}/copy_bounded.bin")))
            .unwrap()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    };
    let [aarch64, x86_64] = [hex("macos-aarch64"), hex("linux-x86_64")];
    if cfg!(target_arch = "aarch64") {
        [aarch64, x86_64]
    } else {
        [x86_64, aarch64]
    }
}

#[test]
fn offline_extend_retries_malformed_proposal_and_records_failure_trace() {
    let dir = TempDirGuard::new("extend-retry-trace");
    let work_ok = dir.path().join("work_ok");
    let user_ok = dir.path().join("user_ok");
    std::fs::create_dir_all(&user_ok).unwrap();

    // Case A: proposal fails turn 1 with `{...}` placeholder, recovers on turn 2 with prior_feedback.
    let [host_hex, other_hex] = copy_bounded_hexes_host_first();
    let valid_spec = r#"KERVEX_EXTEND: {"ensures":[{"id":"retry_prop","expr":"true"}],"suite_values":{"src":["4142"]}}"#.to_string();
    let seen_a = Arc::new(Mutex::new(Vec::new()));
    let backend_a = RecordingExtendBackend {
        responses: Arc::new(Mutex::new(vec![
            (Some("sess_retry_1".into()), "KERVEX_EXTEND: {...}".into()),
            (Some("sess_retry_1".into()), valid_spec),
            (None, format!("KERVEX_ARTIFACT_HEX: {host_hex}")),
            (None, format!("KERVEX_ARTIFACT_HEX: {other_hex}")),
        ])),
        seen_requests: Arc::clone(&seen_a),
    };
    let core_a = TrustedCore::with_backend(dir.path().join("state_ok"), Box::new(backend_a)).unwrap();
    let mut host_a = AgentLoopHost::new(
        core_a,
        VerificationGate::from_driver(MockShaDriver::default()),
        LoopHostConfig::new(&user_ok, dir.path().join("store_ok"), &work_ok)
            .with_seed_slots(Some(repo_root().join("slots")))
            .user_slots_dir(&user_ok),
    )
    .expect("init host A");
    let rep_a = host_a.handle_line("/extend slot.copy_bounded add retry_prop");
    assert!(rep_a.ok, "retry should recover proposal failure: {rep_a:?}");
    let verified_runs: Vec<String> = host_a
        .core()
        .journal()
        .records()
        .iter()
        .filter_map(|r| match &r.event {
            JournalEvent::VerificationRecorded { slot_id, run_id, .. } if slot_id == "slot.copy_bounded" => {
                Some(run_id.clone())
            }
            _ => None,
        })
        .collect();
    // The extension's commit record plus promotion's own, both carrying the gate's run_id.
    assert_eq!(verified_runs, ["mock-feature-growth"; 2], "journal the real run_id");
    let reqs_a = seen_a.lock().unwrap();
    assert_eq!(reqs_a.len(), 4);
    assert_eq!(reqs_a[1].session_id.as_deref(), Some("sess_retry_1"));
    assert!(
        reqs_a[1]
            .prior_feedback
            .as_deref()
            .is_some_and(|f| f.contains("malformed KERVEX_EXTEND JSON") && f.contains("KERVEX_EXTEND_CONFLICT:")),
        "turn 2 must carry exact KERVEX_EXTEND parse feedback: {:?}",
        reqs_a[1].prior_feedback
    );

    // Case B: persistent malformed proposals exhaust 3 attempts and persist last_failure.log.
    let work_fail = dir.path().join("work_fail");
    let user_fail = dir.path().join("user_fail");
    std::fs::create_dir_all(&user_fail).unwrap();
    let seen_b = Arc::new(Mutex::new(Vec::new()));
    let backend_b = RecordingExtendBackend {
        responses: Arc::new(Mutex::new(vec![
            (Some("s1".into()), "KERVEX_EXTEND: {...}".into()),
            (Some("s1".into()), "still broken 2".into()),
            (Some("s1".into()), "KERVEX_EXTEND: {bad3}".into()),
        ])),
        seen_requests: Arc::clone(&seen_b),
    };
    let core_b = TrustedCore::with_backend(dir.path().join("state_fail"), Box::new(backend_b)).unwrap();
    let mut host_b = AgentLoopHost::new(
        core_b,
        VerificationGate::from_driver(MockShaDriver::default()),
        LoopHostConfig::new(&user_fail, dir.path().join("store_fail"), &work_fail)
            .with_seed_slots(Some(repo_root().join("slots")))
            .user_slots_dir(&user_fail),
    )
    .expect("init host B");
    let rep_b = host_b.handle_line("/extend tty.line_editor --module cursor add Ctrl-K");
    assert!(!rep_b.ok);
    assert!(!host_b
        .core()
        .journal()
        .records()
        .iter()
        .any(|r| matches!(r.event, JournalEvent::VerificationRecorded { .. })));
    assert_eq!(seen_b.lock().unwrap().len(), 3, "must attempt exactly 3 times");
    assert!(rep_b.output.contains("last_failure.log"), "{}", rep_b.output);
    let trace_body = std::fs::read_to_string(work_fail.join("last_failure.log"))
        .expect("last_failure.log must be written");
    assert!(trace_body.contains("phase: extend.propose"), "{trace_body}");
    assert!(trace_body.contains("KERVEX_EXTEND: {bad3}"), "{trace_body}");
}

/// A failed `/extend` rewrite records every iteration in `last_failure.log`, including
/// what the agent returned when no artifact was extracted.
#[test]
fn offline_extend_rewrite_failure_trace_records_every_iteration() {
    let dir = TempDirGuard::new("extend-rewrite-trace");
    let work = dir.path().join("work");
    let user = dir.path().join("user");
    std::fs::create_dir_all(&user).unwrap();
    let backend = ScriptedExtendBackend::new(vec![
        r#"KERVEX_EXTEND: {"ensures":[{"id":"trace_prop","expr":"true"}],"suite_values":{"src":["4142"]}}"#
            .to_string(),
        "Here is the plan; hex follows next turn.".to_string(),
        "Still thinking about the ABI.".to_string(),
    ]);
    let core = TrustedCore::with_backend(dir.path().join("state"), Box::new(backend)).unwrap();
    let mut host = AgentLoopHost::new(
        core,
        VerificationGate::from_driver(MockShaDriver::default()),
        LoopHostConfig::new(&user, dir.path().join("store"), &work)
            .with_seed_slots(Some(repo_root().join("slots")))
            .user_slots_dir(&user)
            .max_iterations(2),
    )
    .expect("init host");
    let rep = host.handle_line("/extend slot.copy_bounded add trace_prop");
    assert!(!rep.ok);
    assert!(rep.output.contains("2 no artifact (agent response contained neither"), "{}", rep.output);
    let trace = std::fs::read_to_string(work.join("last_failure.log")).expect("trace written");
    for want in [
        "phase: extend.execute",
        "iter 1: no artifact",
        "Here is the plan; hex follows next turn.",
        "iter 2: no artifact",
        "Still thinking about the ABI.",
    ] {
        assert!(trace.contains(want), "missing {want:?} in\n{trace}");
    }
}

/// A proposer that finds the goal contradicts an existing `[[ensures]]` declines with
/// `KERVEX_EXTEND_CONFLICT:` instead of being pushed by parse-retry feedback into an
/// extension no binary can satisfy: the turn is denied at once with the claim labelled
/// unverified, and nothing is retried, staged, synthesized or committed.
#[test]
fn offline_extend_denies_declined_proposal_without_retry_or_synthesis() {
    let dir = TempDirGuard::new("extend-declined");
    let work = dir.path().join("work");
    let user = dir.path().join("user");
    std::fs::create_dir_all(&user).unwrap();
    let claim = "display_width_classification at cp=0x1f1e6: existing ensures fix width 1, the goal needs 2";
    let seen = Arc::new(Mutex::new(Vec::new()));
    let backend = RecordingExtendBackend {
        responses: Arc::new(Mutex::new(vec![(
            None,
            format!("KERVEX_EXTEND_CONFLICT: {claim}"),
        )])),
        seen_requests: Arc::clone(&seen),
    };
    let core = TrustedCore::with_backend(dir.path().join("state"), Box::new(backend)).unwrap();
    let mut host = AgentLoopHost::new(
        core,
        VerificationGate::from_driver(MockShaDriver::default()),
        LoopHostConfig::new(&user, dir.path().join("store"), &work)
            .with_seed_slots(Some(repo_root().join("slots")))
            .user_slots_dir(&user),
    )
    .expect("init host");

    let rep = host.handle_line("/extend tty.char_width --module wide treat U+1F1E6..U+1F1FF as width 2");
    assert!(!rep.ok);
    assert!(rep.output.starts_with("[DENIED]"), "{}", rep.output);
    assert!(rep.output.contains("unverified agent claim"), "{}", rep.output);
    assert!(rep.output.contains(claim), "{}", rep.output);
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 1, "a decline is final: no proposal retry and no synthesis turn");
    assert!(seen[0].prompt.contains("KERVEX_EXTEND_CONFLICT:"), "the prompt must offer the decline");
    assert_eq!(std::fs::read_dir(&user).unwrap().count(), 0, "nothing committed");
    assert!(
        !std::fs::read_dir(&work)
            .unwrap()
            .any(|e| e.unwrap().file_name().to_string_lossy().starts_with("extend_turn_")),
        "nothing staged"
    );
    let trace = std::fs::read_to_string(work.join("last_failure.log")).expect("trace written");
    assert!(trace.contains("phase: extend.propose"), "{trace}");
    assert!(trace.contains(claim), "{trace}");
}

/// A proposal whose clause real `mukoz` cannot type-check goes back to the proposer with
/// mukoz's diagnostic before any synthesis turn, instead of aborting the rewrite loop at
/// its first gate run; the corrected proposal then extends the entry module `main`.
#[test]
fn live_mukoz_extend_retries_ill_typed_proposal_before_synthesis() {
    let _guard = LIVE_LOCK.lock().unwrap();
    let mukoz = find_live_mukoz_bin().expect("configured MUKOZ_BIN must resolve");
    let dir = TempDirGuard::new("live-extend-ill-typed");
    let store = dir.path().join("store");
    let work = dir.path().join("work");
    let user = dir.path().join("user");
    std::fs::create_dir_all(&user).unwrap();
    let gate = VerificationGate::with_cli(CliMukozDriver::with_binary(&mukoz));
    gate.ensure_qualified("aarch64", &store).expect("qualify aarch64");
    gate.ensure_qualified("x86_64", &store).expect("qualify x86_64");

    let main_hex = |isa_dir: &str| -> String {
        std::fs::read(repo_root().join(format!("slots/tty_line_editor/bindings/{isa_dir}/main.bin")))
            .unwrap()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    };
    let [host_dir, other_dir] = if cfg!(target_arch = "aarch64") {
        ["macos-aarch64", "linux-x86_64"]
    } else {
        ["linux-x86_64", "macos-aarch64"]
    };
    let seen = Arc::new(Mutex::new(Vec::new()));
    let backend = RecordingExtendBackend {
        responses: Arc::new(Mutex::new(vec![
            (
                None,
                r#"KERVEX_EXTEND: {"module":"main","root_ensures":[{"id":"bad_forall","expr":"forall (i) in bv64(0)..bv64(1): true"}]}"#.into(),
            ),
            (
                None,
                r#"KERVEX_EXTEND: {"module":"main","root_ensures":[{"id":"typed_ok","expr":"true"}]}"#.into(),
            ),
            (None, format!("KERVEX_ARTIFACT_HEX: {}", main_hex(host_dir))),
            (None, format!("KERVEX_ARTIFACT_HEX: {}", main_hex(other_dir))),
        ])),
        seen_requests: Arc::clone(&seen),
    };
    let core = TrustedCore::with_backend(dir.path().join("state"), Box::new(backend)).unwrap();
    let mut host = AgentLoopHost::new(
        core,
        gate,
        LoopHostConfig::new(&user, &store, &work)
            .with_seed_slots(Some(repo_root().join("slots")))
            .user_slots_dir(&user)
            .max_iterations(1),
    )
    .expect("init host");

    let rep = host.handle_line("/extend tty.line_editor --module main add a typed clause");
    assert!(rep.ok, "the corrected proposal must extend the slot: {rep:?}");
    assert!(rep.output.contains("[EXTENDED]"), "{}", rep.output);
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 4, "two proposal turns, then one synthesis turn per ISA");
    let feedback = seen[1].prior_feedback.as_deref().unwrap_or_default();
    assert!(
        feedback.contains("CONTRACT_TYPE_ERROR") && feedback.contains("expected variable after forall"),
        "the proposer must get mukoz's diagnostic: {feedback:?}"
    );
    for synth in &seen[2..] {
        assert!(synth.prompt.contains("typed_ok"), "synthesis sees the staged contract");
        assert!(!synth.prompt.contains("bad_forall"), "synthesis never sees the ill-typed clause");
    }
    let committed = std::fs::read_to_string(user.join("tty_line_editor/contract.toml")).unwrap();
    assert!(committed.contains("typed_ok") && !committed.contains("bad_forall"), "{committed}");
}

/// A proposal that makes the contract contradict itself never reaches synthesis: real
/// `mukoz consistency` certifies (CaDiCaL + xiryu-kernel) that the existing width-1 clause
/// and a proposed width-2 clause for the regional indicators U+1F1E6..U+1F1FF cannot both
/// hold, the proposer gets both claims, the case and the residuals back, and after the
/// third contradictory proposal the turn is denied as a certified contradiction. Skipped
/// when mukoz cannot run the solver or the proof checker (`MUKOZ_DRAT_CHECKER`).
#[test]
fn live_mukoz_extend_stops_certified_contradiction_before_synthesis() {
    let _guard = LIVE_LOCK.lock().unwrap();
    let mukoz = find_live_mukoz_bin().expect("configured MUKOZ_BIN must resolve");
    let seed_suite = repo_root().join("slots/tty_char_width/suite.aarch64.toml");
    let probe = std::process::Command::new(&mukoz)
        .arg("consistency")
        .arg(&seed_suite)
        .arg("--gate")
        .output()
        .expect("run mukoz consistency");
    let probe_out = String::from_utf8_lossy(&probe.stdout);
    if probe.status.code() == Some(10)
        && (probe_out.contains("SOLVER_UNAVAILABLE") || probe_out.contains("CHECKER_UNAVAILABLE"))
    {
        eprintln!("skipped: mukoz consistency cannot run its solver or proof checker:\n{probe_out}");
        return;
    }
    assert_eq!(probe.status.code(), Some(0), "the seed contract is consistent:\n{probe_out}");

    let dir = TempDirGuard::new("live-extend-contradiction");
    let work = dir.path().join("work");
    let user = dir.path().join("user");
    std::fs::create_dir_all(&user).unwrap();
    let proposal = r#"KERVEX_EXTEND: {"module":"wide","root_ensures":[{"id":"regional_indicator_wide","expr":"ite(ule(bv64(0x1f1e6), input.cp) and ule(input.cp, bv64(0x1f1ff)), result.width == bv64(2), true)"}],"module_ensures":[{"id":"regional_indicator_is_wide","expr":"ite(ule(bv64(0x1f1e6), input.cp) and ule(input.cp, bv64(0x1f1ff)), result.is_wide == bv64(1), true)"}],"root_suite_values":{"cp":["0x1f1e6","0x1f1ff"]},"module_suite_values":{"cp":["0x1f1e6","0x1f1ff"]}}"#;
    let seen = Arc::new(Mutex::new(Vec::new()));
    let backend = RecordingExtendBackend {
        responses: Arc::new(Mutex::new(vec![(None, proposal.to_string()); 3])),
        seen_requests: Arc::clone(&seen),
    };
    let core = TrustedCore::with_backend(dir.path().join("state"), Box::new(backend)).unwrap();
    let mut host = AgentLoopHost::new(
        core,
        VerificationGate::with_cli(CliMukozDriver::with_binary(&mukoz)),
        LoopHostConfig::new(&user, dir.path().join("store"), &work)
            .with_seed_slots(Some(repo_root().join("slots")))
            .user_slots_dir(&user)
            .max_iterations(1),
    )
    .expect("init host");

    let rep = host.handle_line("/extend tty.char_width --module wide treat U+1F1E6..U+1F1FF as width 2");
    assert!(!rep.ok, "{}", rep.output);
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 3, "three proposal turns and no synthesis turn: {}", rep.output);
    for req in seen.iter() {
        assert!(req.prompt.starts_with("Propose a STRICTLY MONOTONIC"), "never asked to synthesize: {}", req.prompt);
    }
    for feedback in [&seen[1].prior_feedback, &seen[2].prior_feedback] {
        let feedback = feedback.as_deref().unwrap_or_default();
        for want in [
            "existing tty.char_width/display_width_classification",
            "proposed tty.char_width/regional_indicator_wide",
            "input.cp=0x000000000001f1e6",
            "(result.width == bv64(0x0000000000000001))",
            "(result.width == bv64(0x0000000000000002))",
            "KERVEX_EXTEND_CONFLICT:",
            // The checker's file name only: no host path goes to the agent.
            "proof checked by xiryu-kernel: VERIFIED (UNSAT)",
        ] {
            assert!(feedback.contains(want), "missing {want:?} in feedback {feedback:?}");
        }
    }
    assert!(rep.output.starts_with("[DENIED]"), "{}", rep.output);
    assert!(rep.output.contains("certified by mukoz consistency"), "{}", rep.output);
    assert!(rep.output.contains("xiryu-kernel"), "{}", rep.output);
    assert_eq!(std::fs::read_dir(&user).unwrap().count(), 0, "nothing committed");
}

/// [`MockShaDriver`] whose `mukoz consistency` gives `verdict(suite)`.
struct ConsistencyMock {
    inner: MockShaDriver,
    verdict: Box<dyn Fn(&Path) -> Consistency + Send + Sync>,
}

impl ConsistencyMock {
    fn every(verdict: Consistency) -> Self {
        Self { inner: MockShaDriver::default(), verdict: Box::new(move |_| verdict.clone()) }
    }
}

impl MukozDriver for ConsistencyMock {
    fn name(&self) -> &str {
        "consistency-mock"
    }
    fn platform_probe(&self, store: &Path) -> Result<String, GateError> {
        self.inner.platform_probe(store)
    }
    fn platform_qualify(&self, isa: &str, store: &Path) -> Result<String, GateError> {
        self.inner.platform_qualify(isa, store)
    }
    fn check(&self, req: &DriverCheckRequest) -> Result<DriverCheckOutput, GateError> {
        self.inner.check(req)
    }
    fn show(&self, id: &str, disasm: bool, store: &Path) -> Result<String, GateError> {
        self.inner.show(id, disasm, store)
    }
    fn shrink(&self, id: &str, budget: Option<usize>, store: &Path) -> Result<String, GateError> {
        self.inner.shrink(id, budget, store)
    }
    fn replay(&self, id: &str, artifact: Option<&Path>, store: &Path) -> Result<String, GateError> {
        self.inner.replay(id, artifact, store)
    }
    fn sfi_check(&self, artifact: &Path, profile: Option<&str>) -> Result<String, GateError> {
        self.inner.sfi_check(artifact, profile)
    }
    fn consistency(&self, suite: &Path, _store: &Path) -> Result<Consistency, GateError> {
        Ok((self.verdict)(suite))
    }
}

/// `/extend slot.copy_bounded` under `driver`, the agent answering `proposals` identical
/// proposals of clause `cons_prop`, then both ISAs' seed binaries: the report and every
/// request the agent got.
fn run_copy_bounded_extend(
    driver: impl MukozDriver + 'static,
    proposals: usize,
) -> (kervex::loop_host::LoopTurnReport, Vec<SynthesisRequest>) {
    let dir = TempDirGuard::new("extend-consistency");
    let user = dir.path().join("user");
    std::fs::create_dir_all(&user).unwrap();
    let proposal = r#"KERVEX_EXTEND: {"ensures":[{"id":"cons_prop","expr":"result.written == bv64(7)"}],"suite_values":{"src":["4142"]}}"#;
    let [host_hex, other_hex] = copy_bounded_hexes_host_first();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let backend = RecordingExtendBackend {
        responses: Arc::new(Mutex::new(
            std::iter::repeat_n(proposal.to_string(), proposals)
                .chain([format!("KERVEX_ARTIFACT_HEX: {host_hex}"), format!("KERVEX_ARTIFACT_HEX: {other_hex}")])
                .map(|text| (None, text))
                .collect(),
        )),
        seen_requests: Arc::clone(&seen),
    };
    let core = TrustedCore::with_backend(dir.path().join("state"), Box::new(backend)).unwrap();
    let mut host = AgentLoopHost::new(
        core,
        VerificationGate::from_driver(driver),
        LoopHostConfig::new(&user, dir.path().join("store"), dir.path().join("work"))
            .with_seed_slots(Some(repo_root().join("slots")))
            .user_slots_dir(&user),
    )
    .expect("init host");
    let rep = host.handle_line("/extend slot.copy_bounded add cons_prop");
    let seen = seen.lock().unwrap().clone();
    (rep, seen)
}

fn contradiction(core: &[(&str, &str)]) -> Consistency {
    Consistency::Contradiction(Contradiction {
        case_id: "bnd-00003".into(),
        values: vec![("input.src".into(), "0x4142".into())],
        core: core
            .iter()
            .map(|(property, residual)| CoreClaim { property: property.to_string(), residual: residual.to_string() })
            .collect(),
        checker: "xiryu-kernel: VERIFIED (UNSAT)".into(),
    })
}

/// A certified contradiction whose core holds a proposed clause goes back to the
/// proposer, naming the existing and the proposed claim, the case and the residuals and
/// offering the decline; after the last attempt the turn is denied as certified, and
/// the agent is never asked to synthesize.
#[test]
fn offline_extend_retries_contradiction_with_a_proposed_clause() {
    let verdict = contradiction(&[
        ("slot.copy_bounded/written_or_error", "(result.written == bv64(0x2))"),
        ("slot.copy_bounded/cons_prop", "(result.written == bv64(0x7))"),
    ]);
    let (rep, seen) = run_copy_bounded_extend(ConsistencyMock::every(verdict), 3);
    assert!(!rep.ok);
    assert_eq!(seen.len(), 3, "three proposal turns and no synthesis turn: {}", rep.output);
    let feedback = seen[1].prior_feedback.as_deref().unwrap_or_default();
    for want in [
        "contradiction certified by mukoz consistency, proof checked by xiryu-kernel: VERIFIED (UNSAT)",
        "at case bnd-00003 (input.src=0x4142)",
        "existing slot.copy_bounded/written_or_error reduces to (result.written == bv64(0x2))",
        "proposed slot.copy_bounded/cons_prop reduces to (result.written == bv64(0x7))",
        "KERVEX_EXTEND_CONFLICT:",
    ] {
        assert!(feedback.contains(want), "missing {want:?} in feedback {feedback:?}");
    }
    assert!(rep.output.starts_with("[DENIED] mukoz rejects the extended contract or suite: "), "{}", rep.output);
    assert!(rep.output.contains("certified by mukoz consistency"), "{}", rep.output);
}

/// A contradiction among the contract's existing claims alone is not the proposal's:
/// the turn ends after one proposal without feedback.
#[test]
fn offline_extend_contradiction_of_existing_claims_is_final() {
    let verdict = contradiction(&[
        ("slot.copy_bounded/written_or_error", "(result.written == bv64(0x2))"),
        ("slot.copy_bounded/frame.scratch", "(after.scratch == bv64(0x0))"),
    ]);
    let (rep, seen) = run_copy_bounded_extend(ConsistencyMock::every(verdict), 3);
    assert!(!rep.ok);
    assert_eq!(seen.len(), 1, "final after one proposal: {}", rep.output);
    assert!(seen[0].prior_feedback.is_none());
    assert!(rep.output.contains("not attributable to the proposal; not retried"), "{}", rep.output);
    assert!(rep.output.contains("existing slot.copy_bounded/frame.scratch"), "{}", rep.output);
    assert!(!rep.output.contains("proposed slot.copy_bounded/"), "{}", rep.output);
}

/// A contradiction is the proposal's only when its core holds a clause the proposal
/// appended to the contract of the suite that found it: on `tty.char_width --module wide`
/// the module clause counts in the `[monitors]` suite `wide/suite.*.toml`, but an id that
/// only the module list holds does not count in the root suite; and when the monitor
/// suites name the root contract, the root clause counts in them too.
#[test]
fn offline_extend_attributes_contradictions_per_suite_contract() {
    let run = |seed: &Path, verdict: Box<dyn Fn(&Path) -> Consistency + Send + Sync>| {
        let dir = TempDirGuard::new("extend-consistency-per-suite");
        let user = dir.path().join("user");
        std::fs::create_dir_all(&user).unwrap();
        let proposal = r#"KERVEX_EXTEND: {"module":"wide","root_ensures":[{"id":"ri_width","expr":"true"}],"module_ensures":[{"id":"ri_is_wide","expr":"true"}],"root_suite_values":{"cp":["0x1f1e6"]},"module_suite_values":{"cp":["0x1f1e6"]}}"#;
        let seen = Arc::new(Mutex::new(Vec::new()));
        let backend = RecordingExtendBackend {
            responses: Arc::new(Mutex::new(vec![(None, proposal.to_string()); 3])),
            seen_requests: Arc::clone(&seen),
        };
        let core = TrustedCore::with_backend(dir.path().join("state"), Box::new(backend)).unwrap();
        let mut host = AgentLoopHost::new(
            core,
            VerificationGate::from_driver(ConsistencyMock { inner: MockShaDriver::default(), verdict }),
            LoopHostConfig::new(&user, dir.path().join("store"), dir.path().join("work"))
                .with_seed_slots(Some(seed.to_path_buf()))
                .user_slots_dir(&user),
        )
        .expect("init host");
        let rep = host.handle_line("/extend tty.char_width --module wide treat U+1F1E6..U+1F1FF as wide");
        assert!(!rep.ok, "{}", rep.output);
        let calls = seen.lock().unwrap().len();
        (rep.output, calls)
    };
    let is_monitor = |suite: &Path| suite.parent().and_then(Path::file_name) == Some("wide".as_ref());

    let seed = repo_root().join("slots");
    // The monitor suite's contract got `ri_is_wide`: retried.
    let (output, calls) = run(&seed, Box::new(move |suite| {
        if is_monitor(suite) {
            contradiction(&[
                ("tty.char_width.wide/is_wide_classification", "(result.is_wide == bv64(0x0))"),
                ("tty.char_width.wide/ri_is_wide", "(result.is_wide == bv64(0x1))"),
            ])
        } else {
            Consistency::NoContradictionFound
        }
    }));
    assert_eq!(calls, 3, "a proposed module clause in the monitor suite is retried: {output}");
    assert!(output.contains("mukoz rejects the extended contract or suite: wide/suite."), "{output}");
    assert!(output.contains("proposed tty.char_width.wide/ri_is_wide"), "{output}");

    // The root contract never got `ri_is_wide`: final.
    let (output, calls) = run(&seed, Box::new(move |suite| {
        if is_monitor(suite) {
            Consistency::NoContradictionFound
        } else {
            contradiction(&[
                ("tty.char_width/display_width_classification", "(result.width == bv64(0x1))"),
                ("tty.char_width/ri_is_wide", "(result.width == bv64(0x2))"),
            ])
        }
    }));
    assert_eq!(calls, 1, "a module-only id in the root suite is not the proposal's: {output}");
    assert!(output.contains("not attributable to the proposal; not retried"), "{output}");
    assert!(output.contains("existing tty.char_width/ri_is_wide"), "{output}");

    // Monitor suites that name the root contract: it got both clauses, so the root
    // clause found through a monitor suite is the proposal's.
    let shared = TempDirGuard::new("extend-consistency-shared-contract");
    let slot = shared.path().join("tty_char_width");
    let st = std::process::Command::new("cp")
        .arg("-R")
        .arg(seed.join("tty_char_width"))
        .arg(&slot)
        .status()
        .unwrap();
    assert!(st.success());
    for isa in ["aarch64", "x86_64"] {
        let suite = slot.join(format!("wide/suite.{isa}.toml"));
        let text = std::fs::read_to_string(&suite).unwrap();
        std::fs::write(&suite, text.replace("contract = \"contract.toml\"", "contract = \"../contract.toml\"")).unwrap();
    }
    let (output, calls) = run(shared.path(), Box::new(move |suite| {
        if is_monitor(suite) {
            contradiction(&[
                ("tty.char_width/display_width_classification", "(result.width == bv64(0x1))"),
                ("tty.char_width/ri_width", "(result.width == bv64(0x2))"),
            ])
        } else {
            Consistency::NoContradictionFound
        }
    }));
    assert_eq!(calls, 3, "a root clause in a monitor suite naming the root contract is retried: {output}");
    assert!(output.contains("proposed tty.char_width/ri_width"), "{output}");
}

/// The check only denies: an `UNDECIDED` verdict, or a driver without the command,
/// lets the proposal go on to synthesis and commit.
#[test]
fn offline_extend_proceeds_when_consistency_is_undecided_or_unsupported() {
    assert_eq!(
        MockShaDriver::default().consistency(Path::new("suite.toml"), Path::new("store")),
        Ok(Consistency::Undecided(
            "UNSUPPORTED_FEATURE: driver `mock-sha-driver` does not implement consistency".into()
        ))
    );
    let undecided = ConsistencyMock::every(Consistency::Undecided(
        "CHECKER_UNAVAILABLE: cannot start `xiryu-kernel`".into(),
    ));
    let (rep, seen) = run_copy_bounded_extend(undecided, 1);
    assert!(rep.ok && rep.output.contains("[EXTENDED]"), "{}", rep.output);
    assert_eq!(seen.len(), 3, "one proposal turn, then one synthesis turn per ISA");
    let (rep, seen) = run_copy_bounded_extend(MockShaDriver::default(), 1);
    assert!(rep.ok && rep.output.contains("[EXTENDED]"), "{}", rep.output);
    assert_eq!(seen.len(), 3, "one proposal turn, then one synthesis turn per ISA");
}

/// Only a load error naming what the proposal added goes back to the proposer: an
/// environment failure ends the turn after one proposal, with no retry feedback, and
/// says it is not attributable to the proposal; a `[monitors]` contract error naming a
/// proposed clause is retried. The check's scratch store carries the real store's
/// regressions, which the gate would plan.
#[test]
fn offline_extend_retries_only_load_errors_the_proposal_caused() {
    let run = |fail_with: (&'static str, &'static str), proposal: &str| {
        let dir = TempDirGuard::new("extend-load-error");
        let work = dir.path().join("work");
        let user = dir.path().join("user");
        std::fs::create_dir_all(&user).unwrap();
        let regression = Path::new("regressions/tty.line_editor/d/t/reg.json");
        let stored = dir.path().join("store").join(regression);
        std::fs::create_dir_all(stored.parent().unwrap()).unwrap();
        std::fs::write(&stored, "{}").unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let backend = RecordingExtendBackend {
            responses: Arc::new(Mutex::new(vec![(None, proposal.to_string()); 3])),
            seen_requests: Arc::clone(&seen),
        };
        let core = TrustedCore::with_backend(dir.path().join("state"), Box::new(backend)).unwrap();
        let driver = MockShaDriver { fail_under: Some(work.clone()), fail_with: Some(fail_with) };
        let mut host = AgentLoopHost::new(
            core,
            VerificationGate::from_driver(driver),
            LoopHostConfig::new(&user, dir.path().join("store"), &work)
                .with_seed_slots(Some(repo_root().join("slots")))
                .user_slots_dir(&user),
        )
        .expect("init host");
        let rep = host.handle_line("/extend tty.line_editor --module cursor add Ctrl-K");
        assert!(!rep.ok);
        assert_eq!(std::fs::read_dir(&user).unwrap().count(), 0, "nothing committed");
        let seen = seen.lock().unwrap().clone();
        let turn = std::fs::read_dir(&work)
            .unwrap()
            .map(|e| e.unwrap().path())
            .find(|p| p.file_name().unwrap().to_string_lossy().starts_with("extend_turn_"))
            .expect("staged turn");
        assert!(
            turn.join("extend_wellformed_store").join(regression).is_file(),
            "the check store must carry the real store's regressions"
        );
        (rep.output, seen)
    };
    let proposal = r#"KERVEX_EXTEND: {"module":"cursor","module_ensures":[{"id":"op_kill","expr":"true"}],"module_suite_values":{"op":["9"]}}"#;

    let (output, seen) = run(("EMULATOR_UNAVAILABLE", "EMULATOR_UNAVAILABLE: mukoz-emu-icicle not found"), proposal);
    assert_eq!(seen.len(), 1, "an environment failure is final: {output}");
    assert!(seen[0].prior_feedback.is_none());
    assert!(output.contains("EMULATOR_UNAVAILABLE"), "{output}");
    assert!(output.contains("not attributable to the proposal; not retried"), "{output}");

    // A type error in a clause the slot already had is not the proposal's.
    let (output, seen) =
        run(("CONTRACT_TYPE_ERROR", "CONTRACT_TYPE_ERROR: ensures `op_insert`: x"), proposal);
    assert_eq!(seen.len(), 1, "an existing clause's type error is final: {output}");
    assert!(seen[0].prior_feedback.is_none());

    // A bad value for a suite variable the proposal appended to is the proposal's.
    let (output, seen) =
        run(("INPUT_ERROR", "generate.vars.op.values: value 0x1z does not fit in bv64"), proposal);
    assert_eq!(seen.len(), 3, "a proposed variable's value error is retried: {output}");
    assert!(
        seen[1].prior_feedback.as_deref().unwrap_or_default().contains("generate.vars.op.values"),
        "{:?}",
        seen[1].prior_feedback
    );

    let (output, seen) = run(
        ("INPUT_ERROR", "monitor `cursor.plan`: CONTRACT_TYPE_ERROR: ensures `op_kill`: expected variable after forall"),
        proposal,
    );
    assert_eq!(seen.len(), 3, "a proposed clause's type error is retried: {output}");
    let feedback = seen[1].prior_feedback.as_deref().unwrap_or_default();
    assert!(feedback.contains("CONTRACT_TYPE_ERROR: ensures `op_kill`"), "{feedback}");
    assert!(output.contains("mukoz rejects the extended contract or suite"), "{output}");
}

/// A slot change committed to disk keeps the journal record of the accepted run that
/// admitted it even when live activation fails, and nothing claims it went live.
#[test]
fn offline_extend_committed_but_not_live_still_journals_the_accepted_run() {
    let dir = TempDirGuard::new("extend-not-live");
    let user_slots_dir = dir.path().join("user_slots");
    std::fs::create_dir_all(&user_slots_dir).unwrap();
    let [host_hex, other_hex] = copy_bounded_hexes_host_first();
    let backend = ScriptedExtendBackend::new(vec![
        r#"KERVEX_EXTEND: {"ensures":[{"id":"commit_prop","expr":"true"}],"suite_values":{"src":["4142"]}}"#
            .to_string(),
        format!("KERVEX_ARTIFACT_HEX: {host_hex}"),
        format!("KERVEX_ARTIFACT_HEX: {other_hex}"),
    ]);
    let core = TrustedCore::with_backend(dir.path().join("state"), Box::new(backend)).unwrap();
    // The staged checks pass; promotion of the committed User Layer slot cannot be verified.
    let driver = MockShaDriver { fail_under: Some(user_slots_dir.clone()), ..Default::default() };
    let mut host = AgentLoopHost::new(
        core,
        VerificationGate::from_driver(driver),
        LoopHostConfig::new(&user_slots_dir, dir.path().join("store"), dir.path().join("work"))
            .with_seed_slots(Some(repo_root().join("slots")))
            .user_slots_dir(&user_slots_dir),
    )
    .expect("init host");

    let rep = host.handle_line("/extend slot.copy_bounded add commit_prop");
    assert!(!rep.ok);
    assert!(rep.output.contains("[COMMITTED, NOT LIVE]"), "{}", rep.output);
    assert!(user_slots_dir.join("copy_bounded").is_dir(), "extension must be committed");

    let records = host.core().journal().records();
    let accepted: Vec<&String> = records
        .iter()
        .filter_map(|r| match &r.event {
            JournalEvent::VerificationRecorded { slot_id, admission, notes, .. }
                if slot_id == "slot.copy_bounded" && admission == "ACCEPT_WITHIN_SCOPE" =>
            {
                Some(notes)
            }
            _ => None,
        })
        .collect();
    assert_eq!(accepted.len(), 1, "exactly the admitting run is journaled: {accepted:?}");
    assert!(accepted[0].contains("committed"), "{}", accepted[0]);
    assert!(
        !records.iter().any(|r| matches!(&r.event, JournalEvent::SlotActivated { slot_id, .. } if slot_id == "slot.copy_bounded")),
        "the journal must not claim a live activation that did not happen"
    );
}

#[test]
#[ignore = "requires live AI backend + mukoz; run with KERVEX_LIVE_AGENT=1 cargo test --test feature_growth live_agent_extend_smoke -- --ignored --nocapture"]
fn live_agent_extend_smoke() {
    if std::env::var("KERVEX_LIVE_AGENT").as_deref() != Ok("1") {
        return;
    }
    let mukoz = find_live_mukoz_bin().expect("live mukoz binary required");
    let dir = TempDirGuard::new("live-agent-smoke");
    let backend = std::env::var("KERVEX_LIVE_BACKEND").unwrap_or_else(|_| "auto".to_string());
    let bin = PathBuf::from(env!("CARGO_BIN_EXE_kervex"));
    let out = std::process::Command::new(&bin)
        .current_dir(repo_root())
        .args([
            "extend",
            "--slot",
            "tty.line_editor",
            "--module",
            "cursor",
            "--goal",
            "Add op=9 Ctrl-K kill-to-end",
            "--home",
            dir.path().to_str().unwrap(),
            "--backend",
            &backend,
            "--mukoz",
            mukoz.to_str().unwrap(),
        ])
        .output()
        .expect("spawn kervex extend");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success() && stdout.contains("[EXTENDED]"),
        "live extend smoke failed (status={}):\nstdout:\n{stdout}\nstderr:\n{stderr}",
        out.status
    );
}
