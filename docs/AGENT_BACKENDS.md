# Multi-Backend Growth Drivers (Agent Architecture)

## Trust Model & Separation of Concerns

In Kervex's **Verified Self-Growing App Seed** architecture, AI agent backends act strictly as **untrusted growth drivers (catalysts)** invoked on demand when growing, repairing, or evolving a capability. Once a candidate passes verification and crystallizes into a native Peripheral Slot, that slot runs deterministically at native CPU speed with zero LLM calls on subsequent invocations.

Regardless of which growth driver generates or repairs a Peripheral Slot (or proposes a Twin Core patch via `/evolve-core`), its output never bypasses the **Trusted Core** or the fail-closed **[CAPHTECH/mukoz](https://github.com/CAPHTECH/mukoz)** Verification Gate:

```text
+-------------------------------------------------------------------+
|          Pluggable Growth Drivers (Untrusted AI Backends)         |
|   Primary:   Codex App Server  (`codex app-server`, JSON-RPC 2.0) |
|   Secondary: Claude Code       (`claude -p --output-format json`) |
|   Secondary: AGY CLI           (`agy --print --output-format json`)|
|   Custom:    Any `AgentBackend` registered in `BackendRegistry`   |
+---------------------------------+---------------------------------+
                                  | SynthesisResponse (proposal)
                                  v
+-------------------------------------------------------------------+
|         Verification Gate (mukoz) + App Seed Core (W^X)           |
|   Fail-closed ACCEPT_WITHIN_SCOPE -> W^X pal_mem -> pal_trap      |
+-------------------------------------------------------------------+
```

Because `src/agent/*` sits inside the Kervex workspace alongside the Trusted Core, the entire multi-backend module is implemented in **pure Rust `std`** with zero external crate dependencies (including an internal RFC 8259 JSON parser/serializer), keeping the TCB small, auditable, and offline-buildable.

---

## Core Abstraction (`src/agent/mod.rs`)

Every backend implements the `AgentBackend` trait:

```rust
pub trait AgentBackend: Send + Sync {
    fn kind(&self) -> BackendKind;
    fn name(&self) -> &str;
    fn capabilities(&self) -> BackendCapabilities;
    fn probe(&self) -> BackendHealth;
    fn synthesize(&self, req: &SynthesisRequest) -> Result<SynthesisResponse, AgentError>;
}
```

### Key Types

| Type | Purpose |
| :--- | :--- |
| `BackendKind` | Identifies the backend: `CodexAppServer` (`#[default]`), `ClaudeCode`, `Agy`, or `Custom(String)`. Parses aliases case-insensitively (`"codex"`, `"codex-app-server"`, `"claude"`, `"claude-code"`, `"agy"`, `"antigravity"`). |
| `SynthesisRequest` | Carries `slot_id`, target `mukoz` tuple (`aarch64/raw/apple-arm64/none` or `x86_64/raw/sysv-x86_64/none`), optional `contract.toml`/`binding.toml`/`suite.toml` context, task `prompt`, optional `prior_feedback` (`mukoz` counterexample or `pal_trap` fault report), optional `session_id` for multi-turn repair, `working_dir`, and `timeout_ms`. |
| `SynthesisResponse` | Returns `backend_kind`, optional `session_id` (Codex thread ID / Claude session ID / AGY conversation ID), `proposed_summary`, `raw_output`, optional inline `artifact_bytes` or `artifact_path`, and structured `metadata`. |
| `BackendCapabilities` | Advertises `supports_streaming`, `supports_sessions`, and a short `protocol` descriptor. |
| `BackendHealth` | Local non-network availability probe (`available`, resolved `binary_path`, and diagnostic `detail`). |
| `BackendRegistry` | Factory and discovery registry defaulting to `BackendKind::CodexAppServer`, resolving built-in aliases and custom factories registered at runtime. |

---

## Built-In Backends

### 1. Codex App Server — Primary Backend (`src/agent/codex.rs`)

**Codex App Server** (`codex app-server`) is Kervex's default and primary synthesis backend. It speaks newline-delimited **JSON-RPC 2.0 over stdio** (JSONL), separating structured protocol frames on `stdout` from diagnostic logs on `stderr`.

#### Protocol Lifecycle

```text
Kervex Core                                    codex app-server
    |                                                  |
    |-- id=1  initialize { clientInfo } -------------->|
    |<-- id=1 result { serverInfo, userAgent } --------|
    |-- (notif) initialized {} ----------------------->|
    |-- id=2  thread/start (or thread/resume) -------->|
    |<-- id=2 result { thread: { id: "thr_..." } } ----|
    |-- id=3  turn/start { threadId, input } --------->|
    |<-- id=3 result { turn: { id: "turn_..." } } -----|
    |<-- (notif) item/agentMessage/delta { delta } ----|
    |<-- (notif) item/completed { item } --------------|
    |<-- (notif) turn/completed { turn: { status } } --|
```

Key design properties:
- **Multi-Turn Repair:** Passing `SynthesisRequest::session_id` automatically switches step 3 from `thread/start` to `thread/resume`, preserving thread context across iterative `mukoz` counterexample repair rounds.
- **Fail-Closed Approval Handling:** If the server emits a bidirectional approval request (e.g. `item/commandExecution/requestApproval` or `item/fileChange/requestApproval`), Kervex replies automatically according to `ApprovalPolicy` (`ApprovalPolicy::Decline` by default) so headless synthesis never deadlocks or silently grants privileged side effects.
- **Hard Deadline & Clean Reaping:** `StdioProcessTransport` reads stdout/stderr on dedicated threads and enforces `timeout_ms` via bounded channel receives; on timeout or drop, stdin is closed and the child process is terminated and reaped.
- **Testable Transport Boundary:** Protocol state handling runs over the `CodexTransport` / `CodexTransportFactory` traits, enabling both mock executable stdio tests and deterministic in-memory pipe tests without network access or API keys.

### 2. Claude Code — Secondary Backend (`src/agent/claude.rs`)

`ClaudeCodeBackend` invokes the `claude` CLI in non-interactive headless JSON mode:

```sh
claude -p <rendered_prompt> --output-format json \
  [--model <model>] \
  [--permission-mode <mode>] \
  [--allowedTools <csv>] \
  [--resume <session_id>] \
  [--bare]
```

- Parses the JSON envelope on `stdout` (`result`, `session_id`, `is_error`, `subtype`, `total_cost_usd`, `duration_ms`, `num_turns`, and optional `structured_output` / artifact fields).
- Fails closed on non-zero exit status, `is_error: true`, malformed JSON, or wall-clock timeout.

### 3. AGY (Antigravity CLI) — Secondary Backend (`src/agent/agy.rs`)

`AgyBackend` invokes the `agy` CLI in non-interactive print mode:

```sh
agy --print <rendered_prompt> --output-format json \
  --print-timeout <timeout_ms>ms \
  [--model <model>] \
  [--mode <accept-edits|auto|plan>] \
  [--effort <none|low|medium|high|xhigh|max>] \
  [--conversation <session_id>] \
  [--sandbox] \
  [--disable-slash-commands]
```

- Supports structured `--output-format json` (default, extracting `result`/`response`/`text`, `conversation_id`, and metadata) as well as `--output-format text`.
- Enforces both CLI-side `--print-timeout` and process-level hard timeout killing on overrun.

---

## Adding a New Backend

To add another synthesis backend (e.g. a local LLM runner, another CLI agent, or an RPC service):

1. **Implement `AgentBackend`** for your struct (`Send + Sync`), returning `BackendKind::Custom("my-backend".into())` (or a new built-in variant if promoted to first-class).
2. **Register a factory** on `BackendRegistry`:
   ```rust
   let mut registry = BackendRegistry::new();
   registry.register_custom("my-backend", || Box::new(MyBackend::new()));
   let agent = registry.create_by_name("my-backend")?;
   ```
3. **Add deterministic offline tests** in `tests/agent_backends.rs` using a mock executable script or transport double covering happy-path parsing, error handling, and timeouts.
