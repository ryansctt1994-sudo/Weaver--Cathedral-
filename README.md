# Weaver Cathedral Integration Build

> [!NOTE]
> **Portfolio crosswalk — 2026-10-06:** This staging repository uses local evidence-language inherited from earlier handoffs. Its `E3` wording must not be treated as automatic equivalence to the current portfolio ladder. Portfolio-wide state remains **E2 ceiling / W0 / O0 / production prohibited / E4 not earned**; synthesis does not inherit evidence from source repos.

**Status:** Integration/staging build with Phase 1 authority spine merged; PR #19 protected-effect candidate under review  
**Date:** 2026-11-29/30  
**Latest evidence update:** PR #19 is merged at `27813fdccda0a6e7b3404e0f3d7e35b9a239e899` with main CI run #116 PASS. PR #20 candidate source revision `86d1a810675f4cc5a937783ca5865bbf4505d8fe` completed CI run #117 successfully for explicit external-effect reconciliation and deterministic cross-version reproduction. Evidence records: `forge/receipts/PR19_PROTECTED_EFFECT_EVIDENCE_2026-11-30.md` and `forge/receipts/PR20_EXTERNAL_EFFECT_EVIDENCE_2026-11-30.md`.  
**Authority posture:** Architecture and bounded local prototype only. No production, safety, legal, medical, defense, AGI, ASI, or autonomous authority is claimed by this document.  
**Evidence posture:** Protected-effect gates C-MVP-01/02/03 have repository-local `SCOPED_PASS` evidence under declared Linux/SQLite assumptions. Independent reproduction remains absent; portfolio posture remains E2 ceiling / W0 / O0 / HOLD.

---

> **Portfolio role:** this repository is a secondary synthesis/integration surface. It does not supersede `Weaver_Os`, which is the canonical portfolio verification anchor. Evidence from source repositories does not automatically transfer here; imported ideas must earn their own implementation and verification status in this repository.

## 1. Core Thesis

The strongest pattern across the current repository constellation is not one single app. It is a stack:

```text
Agents propose.
Skills execute.
Memory preserves.
Runtime constrains.
Receipts promote.
Governance decides.
```

The master build should therefore become a **governed agentic operating substrate** that combines:

1. **Ruflo-style agent harnessing** for CLI/MCP, swarms, hooks, memory, workflows, and coding-agent orchestration.
2. **Weaver OS verification** for replay protection, schema validation, provenance, release guardrails, and promotion discipline.
3. **ZOREL / Chronicle receipt doctrine** for authorship, artifact indexing, receipts, promotion locks, and Forge/Loom separation.
4. **T81 deterministic substrate** for bounded reproducibility, deterministic VM concepts, governance-at-execution, and reproducibility gates.
5. **AI Research Skills library** for model architecture, fine-tuning, inference, evaluation, RAG, safety, observability, and MLOps skill packs.
6. **Ouroboros/EDEN simulation concepts** for sandboxed adaptive policy experimentation, ECS-style simulation, benchmarks, and performance telemetry.
7. **FreeLattice local-first UX concepts** for single-user privacy, browser/local-first memory, no-surveillance principles, and Merkle-chained user knowledge.
8. **Swarms-style multi-agent orchestration** for hierarchical, graph, sequential, parallel, and mixture-of-agents workflows.
9. **Quillan HNMoE concepts** for council-style expert routing, ethical vigilance, fallback data handling, and experimental MoE research.
10. **ANGELA-style constitutional prompt architecture** only as symbolic/UX inspiration unless implemented with tests. It must not be treated as proof of autonomous agency.

---

## 2. Integration Build Name

```text
WEAVER CATHEDRAL INTEGRATION BUILD v0.1
Codename: FORGE-CROWN
```

Recommended public description:

> Weaver Cathedral is a governed multi-agent research and execution substrate that combines agent orchestration, research skills, deterministic replay, receipt-bound promotion, and local-first memory under explicit evidence gates.

---

## 3. Current Evidence Status

```text
Master blueprint: E1 architecture/scaffold
Phase 1 authority kernel: E2 candidate
Protected effect: E2 candidate; C-MVP-01/02/03 SCOPED_PASS, merged on main
External-effect reconciliation: PR #20 candidate; C-MVP-05 SCOPED_PASS for synthetic/reference model on CI run #117
Agent runtime: first adapter (Claude Code tool gate, `runtime/claude_code_gate`, GAP-003 PARTIAL); orchestrator pending
Skill runtime: scaffold/spec only
Independent reproduction: absent
Production authority: none
```

Phase 1 is merged on `main` through PR #1:

```text
Merge SHA: 1cf86bc1ba7dd7d9c9bdd9270554041b7cc03579
CI result: green
Evidence basis: pytest suite, package install, CLI/module entrypoint, synthetic fixtures, bounded demo scaffold
```

E3 is **not** claimed. E3 requires receipt bundles, logs, replay instructions, artifact hashes, exercised failure transcripts, and a promotion report.

---

## 4. Evidence Boundary

This repository is a **synthesis and staging repo**. It does not inherit every claim from the source repositories. Each imported idea must be reclassified.

```text
Architecture/specification: allowed
Executable implementation: allowed only when code and tests exist here
Authority claim: denied until receipts + tests + independent reproduction exist
Myth/symbolic language: archived or UX-layer only
Production claim: denied by default
Clinical/legal/safety-critical claim: denied by default
Autonomous authority: denied by default
```

Master invariant:

```text
NO RECEIPT = NO PROMOTION
NO TEST = NO EXECUTION CLAIM
NO REPLAY = NO TRUSTED STATE
NO BOUNDARY = NO AUTHORITY
```

---

## 5. Source Repo Contribution Map

| Source repo | Keep | Role in master build | Promotion status |
|---|---|---|---|
| `ruflo` | CLI/MCP harness, plugin model, swarms, memory, hooks, workflows, federation concepts | Agentic execution shell | Candidate implementation source, requires integration tests |
| `Weaver_Os` | replay cache, verifier, schemas, release guard, provenance CLI, promotion discipline | Verification spine | Highest fit for core governance |
| `zorel-kernel` | authorship receipt package, Chronicle manifest, artifact index, Forge/Loom boundary, invariants | Provenance and receipt doctrine | Preserve as governance doctrine, executable receipts preferred |
| `t81-foundation` | deterministic stack, TISC/VM concept, Axion policy kernel, repro gate, authority levels | Deterministic execution substrate | Future hard-runtime layer |
| `AI-Research-SKILLs` | research lifecycle skills, installer pattern, safety/RAG/eval/MLOps coverage | Skill library | Use as modular skill pack inspiration |
| `CyberStrike` | exact scope check, baseline/test comparison, reproducible-difference gate, duplicate suppression | Defensive findings evidence pattern | Clean-room implementation candidate; no offensive runtime or AGPL code imported |
| `swarms` | multi-agent orchestration, hierarchical/parallel/graph workflows, retries, async, type safety | Multi-agent workflow layer | Use as orchestration model, do not overclaim production readiness here |
| `FreeLattice` | local-first UX, IndexedDB persistence, Merkle Core, no surveillance, single-file portability | Human-facing local interface | UX layer and memory principles |
| `Ouroboros` | sandbox execution, patch management, IPC, ECS simulation, Weaver policy sandbox, benchmarks | Simulation and experimental policy arena | Research sandbox only |
| `Quillan-v4.2-repo` | HNMoE/council routing idea, fallback data handling, training loop concepts | Experimental model research branch | Quarantine from authority path until cleaned/tested |
| `ANGELA` | constitutional self-description, prompt architecture, ethical framing | Narrative/prompt layer | Must remain non-executive unless formalized/tested |

---

## 6. Target Architecture

```text
weaver-cathedral/

  core/
    authority/              # envelopes, receipts, replay checks, promotion evaluator
    provenance/             # build/release receipts, manifests, SLSA-like records
    policy/                 # constitutional and operational policies
    schemas/                # JSON schemas and typed contracts

  runtime/
    orchestrator/           # task router, agent lifecycle, workflow graph
    sandbox/                # tool execution, patch execution, simulation safe zones
    determinism/            # deterministic replay adapters, repro gates, test fixtures
    memory/                 # local-first memory, Merkle logs, retrieval indexes

  agents/
    registry/               # agent definitions, roles, permissions, skill access
    councils/               # MoE/council-style expert routing experiments
    swarms/                 # graph, sequential, parallel, hierarchical workflows

  skills/
    research/               # model architecture, training, eval, RAG, inference, MLOps
    code/                   # testgen, docs, security audit, patch review
    governance/             # receipts, promotion checks, claim audits

  forge/
    demos/                  # executable demonstration-as-evidence packages
    receipts/               # generated receipts and logs
    benchmarks/             # performance, determinism, replay, safety checks
    issue_exports/          # failed demos auto-create blockers

  loom/
    doctrine/               # symbolic, interpretive, UX, philosophical material
    prompts/                # non-authoritative prompt templates
    archives/               # preserved but non-executive materials

  governance/
    promotion_rules.md
    evidence_ladder.md
    authority_passports.md
    source_boundary.md
    open_gap_ledger.md
```

---

## 7. Execution Model

Every operation moves through five gates:

```text
1. Proposal Gate
   An agent, user, or workflow proposes an action.

2. Policy Gate
   Role, permission, risk, and scope are checked.

3. Evidence Gate
   Required inputs, receipts, schemas, tests, and provenance are verified.

4. Execution Gate
   Action runs in the correct sandbox with bounded permissions.

5. Promotion Gate
   Result becomes trusted only if logs, receipts, replay, and claims match.
```

No agent is allowed to promote its own output into trusted state without externalized evidence.

---

## 8. Master Components

### 8.1 Authority Kernel

**Status:** Phase 1 merged. E2 candidate after green CI.

Implemented in PR #1:

- `core/authority/` package
- Pydantic envelope, receipt, verification result, and promotion decision models
- deterministic SHA-256 receipt generation and verification
- bounded in-memory replay cache
- verifier with schema, payload hash, and replay checks
- fail-closed promotion evaluator
- JSON schemas for envelope, receipt, and promotion decisions
- synthetic fixtures
- pytest suite
- CLI via `weaver-authority` and `python -m core.authority`
- GitHub Actions CI
- authority spine demo scaffold under `forge/demos/authority_spine_001/`

Added in PR #9:

- named hash profiles, with RFC 8785 JCS the default for new formats; receipt v2 binds its profile (GAP-013, closed)
- `Chronicle`, a hash-chained JSON Lines log, and `weaver-authority chronicle-verify`
- `UncertaintyGate`, a fail-closed gate with HMAC-signed, request-bound, expiring, single-use overrides
- `SqliteReplayStore`, persistent and atomic across processes on one host (GAP-002)
- an evidence bundle for `authority_spine_001`, rebuilt and compared across Python 3.11–3.13 in CI (GAP-005)
- `skills/governance/claim_audit`, which enforces the Blocking Rule in CI (GAP-004)

Current commands:

```bash
python -m pip install -e ".[dev]"
pytest -q
python -m core.authority --help
python -m core.authority verify core/authority/fixtures/valid_envelope.json
python -m core.authority promote demo.authority_spine.001 E1 --evidence declared_claim,file_scaffold,risk_boundary
```

Remaining boundary:

```text
Persistent replay: single-host SQLite store; expiring nonces can be pruned, envelope nonces are kept forever (GAP-002)
Signature verification: not implemented (envelopes are unsigned; gate overrides use a shared HMAC key)
E3 receipt bundle: builds and verifies; promotion report and governance decision missing (GAP-005)
Independent reproduction: absent (GAP-006)
Production authority: none
```

### 8.2 Agent Harness

Borrow from Ruflo and Swarms.

First piece in place: [`runtime/claude_code_gate`](runtime/claude_code_gate/README.md), a fail-closed Claude Code `PreToolUse` hook that sends every tool call through `UncertaintyGate` and chronicles the decision (GAP-003, PARTIAL). Unlike Ruflo's hooks, which always exit 0, it blocks whenever it cannot decide.

Responsibilities:

- agent registry
- skills routing
- multi-agent workflow graphs
- memory access controls
- background loops only when explicitly scheduled
- task traces
- model/provider abstraction
- tool permission boundaries

Agent classes:

```text
Planner       proposes decompositions
Builder       writes code/docs
Verifier      runs tests and validates receipts
Archivist     preserves source/provenance
Sentinel      blocks unsafe or overclaimed promotion
Researcher    uses skill packs and citation discipline
Operator      human-authorized execution interface
```

### 8.3 Skill Forge

Borrow from AI-Research-SKILLs and Ruflo plugins.

First categories:

```text
research.eval
research.rag
research.safety
research.inference
research.finetuning
code.testgen
code.docs
code.security_audit
governance.receipts
governance.claim_audit
governance.promotion
```

Each skill must include:

```text
SKILL.md
examples/
tests/
inputs.schema.json
outputs.schema.json
risk.md
receipts.md
```

### 8.4 Deterministic/Repro Layer

Borrow from T81 and Weaver OS.

Responsibilities:

- deterministic fixtures
- pinned environment profiles
- replayable command logs
- artifact hash manifests
- bounded determinism registry
- reproducibility gate

Evidence rule:

```text
If an output cannot be replayed from repository materials, it cannot advance beyond E1/E2 depending on available scaffolding.
```

### 8.5 Local-First Memory and UX

Borrow from FreeLattice.

Responsibilities:

- user-owned local memory
- Merkle-chained memory entries
- export/import portability
- no hidden telemetry
- local browser UI option
- visible memory provenance

Memory classifications:

```text
scratch        temporary, discardable
working        task-bound context
canon          user-approved stable knowledge
receipt        immutable evidence record
archive        preserved but non-authoritative
```

### 8.6 Simulation and Policy Sandbox

Borrow from Ouroboros/EDEN.

Responsibilities:

- run adaptive policies against synthetic fixtures
- benchmark routing, latency, memory, and policy effects
- test failure paths
- isolate experimental self-improvement loops from authority path

Hard boundary:

```text
Simulation can generate hypotheses.
Simulation cannot certify deployment authority.
```

### 8.7 Council / MoE Research Track

Borrow from Quillan. Use only as a research pattern:

- expert routing
- council adjudication
- fallback data behavior
- ethical vigilance logs
- hierarchical reduction

Do not carry over unsupported consciousness, peer-validation, or authority language into engineering claims.

---

## 9. Evidence Ladder

```text
E0  Idea or symbolic concept
E1  Scaffold exists
E2  Locally executable
E3  Reproducible package with receipts
E4  Independently reproduced by external witness
E5  Domain validation where applicable
E6  Production-certified deployment where applicable
```

Promotion rules:

```text
E0 -> E1 requires file scaffold and declared claim.
E1 -> E2 requires local executable command and passing tests.
E2 -> E3 requires receipts, logs, deterministic fixture, failure path, and replay instructions.
E3 -> E4 requires independent witness reproduction.
E4 -> E5 requires domain-specific validation.
E5 -> E6 requires operational certification and deployment controls.
```

---

## 10. Build Phases

### Phase 0 — Seal the Synthesis

**Status:** Complete.

Deliverables:

- this README
- source contribution map
- evidence ladder
- authority boundary
- open gap ledger

### Phase 1 — Minimal Verification Spine

**Status:** Completed and merged. E2 candidate.  
**Evidence:** Green CI on PR #1, pytest suite, package install, CLI/module entrypoint, synthetic fixtures, bounded demo scaffold.  
**Next:** Promotion report and governance decision for the evidence bundle (GAP-005), then independent reproduction (GAP-006). Persistent replay landed in PR #9.

Delivered:

- `core/authority/` package
- schema validator
- in-memory replay cache
- receipt generator/verifier
- pytest suite
- CLI/module entrypoints
- synthetic fixtures
- demo scaffold
- CI workflow

Exit gate status:

```text
pytest -q passes in CI.
Receipt demo scaffold exists.
Full E3 replay package is not yet complete.
```

### Protected-Effect Reference — PR #19 candidate

The candidate protected-effect path adds:

- strict `ProposalV1` with RFC 8785/JCS identity;
- Ed25519 `GrantV1` bound to issuer/key, principal, owner, proposal digest, resource, verb, operation, epochs, nonce and validity window;
- a separate SQLite resource owner;
- atomic protected state + grant consumption + journal + outbox + idempotent result;
- exact retry semantics and divergent-operation rejection;
- exception-injection and fresh-process-death recovery checks at four transaction checkpoints;
- a three-UID Linux specimen separating proposer, issuer and resource owner;
- a deterministic `protected_effect_001` evidence package reproduced across Python 3.11-3.13;
- a witness protocol for later distinct-operator reproduction.

The scoped evidence record is `forge/receipts/PR19_PROTECTED_EFFECT_EVIDENCE_2026-11-30.md`. External freshness, external-effect reconciliation, dedicated revocation-race testing, privileged-host threats and independent reproduction remain open.

### External-Effect Reconciliation — PR #20 candidate

The candidate reconciliation layer preserves the rule `COMMITTED_LOCAL != OBSERVED_EXTERNAL`.

It implements:

- `PREPARED -> DISPATCHED -> CONFIRMED | REJECTED | UNKNOWN_EFFECT`;
- durable dispatch IDs and exact idempotent dispatch retry;
- immutable observation IDs bound to status and evidence digest;
- later resolution of `UNKNOWN_EFFECT` through a new observation;
- terminal-state conflict rejection;
- journaled dispatch/observation transitions;
- a deterministic lost-ack specimen whose synthetic idempotent remote applies once across retry.

CI run #117 passed across Python 3.11-3.13 and the external-effect bundle reproduced byte-identically across those interpreters.

This is a scoped reference result only. A real provider adapter, authenticated observation source, provider-specific retry/query behavior, external freshness anchor, and distinct-operator reproduction remain open.

### Phase 2 — Agent Harness Adapter

Deliverables:

- agent registry
- skill manifest format
- role policy binding
- workflow trace format
- sandboxed task runner

Exit gate:

```text
A Planner -> Builder -> Verifier workflow runs on a synthetic task and produces receipts.
```

### Phase 3 — Skill Forge

Deliverables:

- installable skill package format
- first governance/research/code skills
- skill tests
- skill risk metadata

Exit gate:

```text
Each skill has schema, examples, tests, and receipt instructions.
```

### Phase 4 — Local-First Memory

Deliverables:

- Merkle memory log
- import/export
- memory classification
- UI or CLI viewer

Exit gate:

```text
Memory entries can be created, hashed, exported, imported, and verified.
```

### Phase 5 — Demonstration-as-Evidence

Deliverables:

- executable demo scaffold
- synthetic fixtures
- success and failure paths
- auto blocker generation
- promotion report

Exit gate:

```text
A demo cannot self-promote without logs, receipts, and replay success.
```

---

## 11. Non-Negotiable Boundaries

1. Symbolic systems may inspire UI, language, archive structure, and pedagogy, but not runtime authority.
2. No model output is trusted by default.
3. No agent may grant itself permission.
4. No simulation result counts as real-world validation.
5. No clinical, legal, defense, safety-critical, or financial use claim exists until domain validation and human authority are documented.
6. Public materials must distinguish architecture, prototype, test result, and production capability.
7. Missing evidence causes HOLD, not narrative promotion.

---

## 12. Immediate Next Work

```text
1. Add an external monotonic freshness anchor for restore/rollback detection.
2. Integrate one real external provider/adapter with provider-specific idempotency and status-query evidence.
3. Freeze and test concurrent revocation-vs-commit race semantics.
4. Complete a distinct-operator reproduction using `forge/demos/protected_effect_001/WITNESS.md`.
5. Complete the authority-spine promotion report/governance decision without inferring portfolio promotion.
```

---

## 13. Current Verdict

This master build should not be a giant merged pile. It should be a **governed synthesis layer**.

The best build is:

```text
Ruflo/Swarms for agent motion
AI-Research-SKILLs for capability packs
Weaver OS for verification
ZOREL for receipts and invariant doctrine
T81 for deterministic/reproducible runtime direction
FreeLattice for local-first UX and Merkle memory
Ouroboros for simulation sandboxing
Quillan for experimental council/MoE research
ANGELA for symbolic constitutional language only
```

Final posture:

```text
MASTER BUILD: E1 architecture with Phase 1 authority kernel at E2 candidate
AUTHORITY DEFAULT: NONE
PROMOTION DEFAULT: HOLD beyond proven evidence
IMPLEMENTATION NEXT: persistent replay or Phase 2 agent harness
```
