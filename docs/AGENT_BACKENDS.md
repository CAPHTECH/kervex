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

Because `src/agent/*` sits inside the Kervex workspace alongside the Trusted Core, the multi-backend module uses **Rust `std` plus the PAL's process-group ownership** (`src/pal/process_group.rs`, the minimal Unix FFI shared with PAL `proc_run` and `PalChild`), with zero external crate dependencies, keeping it auditable and offline-buildable. Agent envelopes and LoopAction routing use the shared internal RFC 8259 JSON parser; each consumer applies its own schema after syntax validation.

Built-in defaults are read-only proposal modes: Codex uses a read-only sandbox, Claude uses restricted plan mode with only Read/Grep/Glob available, and AGY uses plan mode with terminal sandbox restrictions. **Under default configuration, peripheral synthesis must return artifact bytes inline as hex**, rather than depending on writing an artifact file. Core evolution returns patch descriptions for the host to validate and apply. Operator configuration can broaden the defaults; it is trusted operator input, not permission granted by agent output. Every Kervex-initiated turn sets `SynthesisRequest::working_dir` to a scratch directory rather than the process cwd: `<work_dir>/planner` for natural-language planning, `<work_dir>/extend_propose` for `/extend` proposals, the rewrite loop's work directory for synthesis, and the isolated source snapshot for Core evolution and AI rebase. AGY's documented terminal sandbox is not evidence of complete filesystem or custom-tool confinement. No real-backend permission enforcement is established by the offline mock tests.

Natural-language planning cannot execute core evolution, even if the backend returns an `evolve_core` action. It responds with explicit `/evolve-core <goal>` guidance; only that operator command or the `evolve-core` CLI starts evolution.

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
| `SynthesisRequest` | Carries `slot_id`, target `mukoz` tuple (`aarch64/raw/apple-arm64/none` or `x86_64/raw/sysv-x86_64/none`), optional `contract.toml`/`binding.toml`/`suite.toml` context, task `prompt`, optional `prior_feedback` (`mukoz` counterexample or `pal_trap` fault report), optional `session_id` for multi-turn repair, `working_dir`, and `timeout_ms` (`0` uses `DEFAULT_TIMEOUT_MS` = `300,000` ms / 5 min; planning, `/extend`, and `/rewrite` per-turn budgets default to `300,000` ms and respect `KERVEX_AGENT_TIMEOUT_MS`). |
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
- **Default Model:** Sends `gpt-6.2-sol` (`DEFAULT_CODEX_MODEL`, overrideable via `KERVEX_CODEX_MODEL`, `CodexConfig::with_model`, or `CodexConfig::without_model`) on both `thread/start` and `thread/resume`.
- **Multi-Turn Repair:** Passing `SynthesisRequest::session_id` switches `thread/start` to `thread/resume`, preserving thread context. Both requests send the same configured sandbox, RPC approval policy, model, and working directory (when set); resume additionally sends threadId. Tests verify outgoing JSON, not the real app-server's enforcement.
- **Approval Handling:** Incoming approval requests are answered with `ApprovalPolicy::Decline` by default. Separately, the default RPC `approvalPolicy="never"` asks the server not to request interactive approval: the read-only sandbox, not the absence of approval requests, constrains execution. Operator configuration can override these policies.
- **Deadline & Bounded I/O:** Reads and all writes (including setup and approval replies) share the request deadline. The stdout reader has a one-frame bounded channel; incoming frames are limited to 1 MiB, the retained transcript to 8 MiB (including line separators), accumulated message deltas to 4 MiB, and stderr to 256 KiB. Oversized buffers are errors, never successful truncated proposals. Serialization, spawning, OS scheduling, and teardown can add overhead; this is not a real-time latency guarantee.
- **Process Ownership:** Each invocation has its own Unix session and process group, without a controlling terminal, so no descendant can be stopped by the host's terminal. Normal CLI exit polling uses `waitid` with `WNOWAIT`, so the unreaped leader pins the group's numeric identity. On success, error, timeout, or transport drop, Kervex signals the group, retires its registry entry, lets any in-flight scan finish using that identity, then reaps the leader and joins the I/O workers. This requires exclusive ownership of leader reaping (no external reaper or auto-reaping SIGCHLD policy). Process groups do not contain deliberately escaping descendants (for example, a child that creates a new session); they are not a security sandbox.
- **Host Termination:** On the first child spawn through the PAL (a backend, or PAL `proc_run`/`PalChild`, which run `mukoz`, `cargo` and `ssh-keygen`), Kervex installs process-wide SIGINT/SIGTERM/SIGHUP handlers with `sigaction` and records the owning host PID. A fixed registry, shared by backends and PAL children, permits at most 64 simultaneously live groups. One final scan sends SIGKILL to registered groups **after** observing zero outstanding publishers, before restoring and re-raising the triggering signal. If publication is in progress, the last publisher can finish termination instead. The handler and publish section mask termination signals and PAL trap/watchdog signals, including SIGUSR2, without replacing the PAL dispositions. A non-exec fork child cannot scan the copied registry; it re-raises its own signal with the default disposition where the OS permits those calls. Handlers are installed only over a `SIG_DFL` disposition: a termination signal the environment ignores (an inherited `SIG_IGN`, e.g. under `nohup` or in a background job) stays ignored, for the host and its children. Backend exec children start with an empty signal mask, and exec resets the registry handler to the default disposition. The handler uses only native atomics and async-signal-safe Unix calls, without allocation, locks or waiting. OS spawn/scheduling can delay cancellation; host SIGKILL and deliberate backend escape are outside this guarantee.
- **Darwin process creation:** Backend launches, PAL `proc_run` and `PalChild::spawn`, Twin boots, isolated forks, and test-parent launches use the same process-creation lock. Darwin's `pipe()` then `fcntl(CLOEXEC)` sequence must not race with a sibling launch: an inherited exec-status pipe can keep a backend publisher stuck even after both children have execed. The boundary covers descriptor setup through the exec handshake; for an isolated fork, the parent closes its result writer before releasing the lock. Backend callers waiting for the lock are not publishers, and the signal handler never takes it. Monitoring, stream I/O, child waits, and signal re-raise are outside the boundary. This covers cooperating launches, not foreign fork callers or arbitrary open file descriptors in a non-exec child.
- **Testable Transport Boundary:** Protocol state handling runs over the `CodexTransport` / `CodexTransportFactory` traits, enabling both mock executable stdio tests and deterministic in-memory pipe tests without network access or API keys.

### 2. Claude Code — Secondary Backend (`src/agent/claude.rs`)

`ClaudeCodeBackend` invokes the `claude` CLI in non-interactive headless JSON mode:

```sh
claude -p --output-format json \
  --restricted --strict-mcp-config --tools Read,Grep,Glob \
  [--model <model>] \
  [--permission-mode <mode>] \
  [--allowedTools <csv>] \
  [--resume <session_id>] \
  [--bare]
```

- Parses the JSON envelope on `stdout` (`result`, `session_id`, `is_error`, `subtype`, `total_cost_usd`, `duration_ms`, `num_turns`, and optional `structured_output` / artifact fields).
- Defaults `--model` to `claude-opus-5-5` (`DEFAULT_CLAUDE_MODEL`, overrideable via `KERVEX_CLAUDE_MODEL`, `ClaudeConfig::with_model`, or `ClaudeConfig::without_model`).
- Fails closed on non-zero exit status, `is_error: true`, malformed JSON, or wall-clock timeout.
- Sends the rendered prompt on stdin (not argv), closing stdin after delivery. The same timeout covers stdin delivery and output collection. CLI stdout/stderr capture is limited to 8 MiB per stream; overflow is an error.
- Defaults `--permission-mode` to `plan`; restricted mode confines file tools to working directories and removes ambient user/project/local settings. `--strict-mcp-config` excludes ambient MCP configurations, and `--tools` limits available built-ins, unlike an auto-approval allowlist. Resume receives these restrictions as well. The synthesis working directory is the supplied work/scratch directory.
- `--bare` is optional minimal execution, not a blanket security or local-config-free guarantee; managed policy/hooks can still apply. Explicit operator flags/configuration may broaden defaults.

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
- Defaults `--model` to `gemini-4-neon-high` (`DEFAULT_AGY_MODEL`, overrideable via `KERVEX_AGY_MODEL`, `AgyConfig::with_model`, or `AgyConfig::without_model`).
- Defaults to `--mode plan --sandbox --disable-slash-commands` on new and resumed turns. The installed help describes the sandbox as **terminal restrictions**, not complete filesystem/custom-tool confinement. This limitation remains unverified against real agent execution.
- Retains the rendered prompt in argv for the existing JSON/text output protocol: local help documents stdin for stream-json (which requires a different output protocol), not plain-text stdin with this protocol. Before spawn, rejects prompts over 131,071 UTF-8 bytes, reserving the NUL byte under Linux's 128 KiB per-argument ceiling. **AGY prompts remain visible to process inspection (`ps`)**; the limit does not provide confidentiality or guarantee against total argv/environment size limits.
- Enforces CLI-side `--print-timeout` and process-level deadline with group cleanup on overrun. Stdout/stderr have explicit 8 MiB per-stream capture limits, shared with Claude.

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
