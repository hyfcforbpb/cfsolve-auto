# Binary Envelope Native Chain Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Complete the current Cloudflare binary-envelope chain from real Chrome capture through native production POST and authorized ChallengePage acceptance.

**Architecture:** Keep one encrypted envelope and expose equivalent base64/raw representations. The capture proxy preserves the browser's incoming representation; native HTTP selects the representation measured by the active Profile's request Content-Type. VM runner recognition accepts equivalent arrow wrappers without loosening VM structural validation.

**Tech Stack:** Rust, bytes/wreq, Oxc AST, Python maintenance CLI, GitHub Actions.

**Spec:** `docs/STATUS.md` plus the observed run `49900841000`: binary rewrap produced one session and two recorded POSTs; remaining extraction category was `runner`.

## Global Constraints

- All tests, Cargo/Clippy, wheel builds, browser captures and live acceptance run on GitHub Actions, not the Windows workstation.
- Production never launches or imports a browser. Browser code remains under `tools/profile_lab` only.
- Do not edit answers, reference digests, stable Profiles, releases or PyPI state.
- Do not upload raw scripts, URLs with challenge tokens, Cookies, POST bodies, screenshots, CA material or browser profiles.
- No alternate-format retry after a server rejection. Profile transport evidence selects the one outgoing representation.
- Existing base64 behavior and raw binary structural/RSA validation must both remain fail-closed.

## Review Focus

- A malformed text or binary body must not acquire a new acceptance path; cover this in Task 1 codec tests.
- A binary body must never be converted with `from_utf8_lossy`; cover this in Tasks 1 and 2 byte-equality tests.
- A text Profile must retain byte-for-byte legacy behavior; cover this in Task 2 HTTP tests.
- An octet-stream Profile must send raw bytes and matching Content-Length without global header overrides; cover this in Task 2.
- Runner arrow support must still find the same class/run function and entry position; cover this in Task 1 AST tests.

---

### Task 1: Shared envelope and runner extraction

**Files:**
- Modify: `src/challenge/codec.rs`
- Modify: `src/challenge/program.rs`
- Modify: `src/vm/extract.rs`

**Interfaces:**
- Consumes: existing strict `Envelope::{decode_wire, encode_wire}` and `WireFormat`.
- Produces: `EncodedBody { text: String, raw: Vec<u8> }`, `EncodedBody::text() -> &str`, `EncodedBody::bytes(binary: bool) -> &[u8]`, and `SessionEncoder::encode(&self, payload: &Payload) -> EncodedBody`.
- Produces: runner recognition for `function(p) { return run(...); }` and `(p) => run(...)` with identical class/run/entry validation.

- [ ] **Step 1: Write failing tests** proving both representations decode to identical envelope bytes, malformed inputs stay rejected, and arrow runners preserve VM structure.
- [ ] **Step 2: Run the focused GitHub Cargo tests and verify RED before implementation.**
- [ ] **Step 3: Implement one envelope build followed by base64/raw serialization; do not encrypt the frame twice or change the seed.**
- [ ] **Step 4: Run full GitHub Cargo tests and Clippy; verify GREEN.**

### Task 2: Native byte-body HTTP and diagnostics

**Files:**
- Modify: `src/http.rs` (crate-visible helper re-export only)
- Modify: `src/http/requests.rs`
- Modify: `src/session/channel.rs`
- Modify: `src/session/widget.rs`
- Modify: affected existing HTTP/session tests only

**Interfaces:**
- Consumes: Task 1 `EncodedBody` and `SessionEncoder::encode`.
- Produces: `challenge_body_uses_binary(client: &BrowserClient, orchestrator: bool) -> bool`, selecting `ChallengePost` when false and `OrchestratorPost` when true; compare the trimmed MIME main type exactly (case-insensitive), allowing `;` parameters and rejecting lookalike suffixes.
- Produces: `post_challenge`/`post_orchestrator` accepting byte bodies; Profile-driven binary selection for `ChallengePost` versus `OrchestratorPost`.
- Produces: request diagnostics that retain legacy text bodies but never lossy-convert raw bodies; binary request Content-Type is `application/octet-stream`.

- [ ] **Step 1: Write failing tests** for exact raw bytes, Content-Length, legacy text behavior, independent iframe/orchestrator selection, and safe request diagnostics.
- [ ] **Step 2: Run focused GitHub tests and verify RED before implementation.**
- [ ] **Step 3: Implement byte propagation and Content-Type selection from the active Profile's fixed measured header; do not override global/default fingerprint headers.**
- [ ] **Step 4: Run full GitHub CI across Cargo, Clippy and Python 3.10–3.13; verify GREEN.**

### Task 3: One integrated authorized acceptance run

**Files:**
- Modify only if evidence requires: `tools/profile_lab/normal_chrome.py` fixed safe diagnostics and `docs/STATUS.md` actual result.

**Interfaces:**
- Consumes: Tasks 1–2 at one reviewed commit and one newly built Ubuntu wheel.
- Produces: sanitized capture/acceptance evidence; no stable promotion.

- [ ] **Step 1: Build the integrated wheel on GitHub and run authorized normal-Chrome ChallengePage capture.**
- [ ] **Step 2: Require complete clean-donor payload extraction, native clearance/get_cleared normal-page acceptance, and fresh no-answers negative-control failure.**
- [ ] **Step 3: If extraction still reports `runner`, emit only fixed AST-shape counts; do not guess another wrapper patch or expose script text.**
- [ ] **Step 4: Record exact evidence and unresolved Turnstile/JSD boundaries in `docs/STATUS.md`; do not claim all modes pass or publish a Release.**
