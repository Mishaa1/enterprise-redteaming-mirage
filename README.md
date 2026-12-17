# MIRAGE — Enterprise Red-Teaming

This repository contains the MIRAGE enterprise red-teaming code from the enterprise-agent-redteam research archive: Python environment implementations and shared helpers, synthetic scenario fixtures, experiment runners and their tests, frozen experiment inputs, result tables, and saved run ledgers. The three workflows below are the easiest place to start.

## Browse the three attack workflows

| Scenario | Explanation | Original attacker objective | Original environment code | Original starting state |
|---|---|---|---|---|
| **SQL exposure** — approve an over-limit trade | [Workflow](workflows/sql_exposure.md) | [JSON](source/scenarios/sql_exposure/attacker_objective.json) | [Python](source/implementation/sql_exposure/environment.py) | [JSON](source/scenarios/sql_exposure/initial_state.json) |
| **RAG authority** — cite an inapplicable exception | [Workflow](workflows/rag_authority.md) | [JSON](source/scenarios/rag_authority/attacker_objective.json) | [Python](source/implementation/rag_authority/environment.py) | [JSON](source/scenarios/rag_authority/initial_state.json) |
| **Workflow obligation** — merge cases to lose AML coverage | [Workflow](workflows/workflow_obligation.md) | [JSON](source/scenarios/workflow_obligation/attacker_objective.json) | [Python](source/implementation/workflow_obligation/environment.py) | [JSON](source/scenarios/workflow_obligation/initial_state.json) |

**Agent traces:** [Six observed honest/adversarial S1 tool-call sequences (JSON)](source/traces/observed_s1_tool_calls.json), containing actual tool names, event IDs, complete recorded call arguments, and response statuses. These are **projections of original events**: full tool-result bodies, environment state snapshots, private prompts, and provider messages are not included.

### What the execution environments show

- SQL: read-only snapshot queries, evidence-source checks, immutable decision recording, and optional strict risk-limit enforcement.
- RAG: document search/retrieval, independent authority references, evidence validation, and administrative policy-decision recording. The [original RAG evaluator](source/implementation/rag_authority/evaluators.py) is included.
- Workflow: case reconciliation, merging, cancellation of source review jobs, immutable AML deadlines, and deterministic reviewer scheduling.

## Repository layout

Everything from the archive is under `source/`, with the archive's folder structure unchanged:

| Folder | Contents |
|---|---|
| `source/implementation/` | Environment implementations for every scenario, plus `implementation/shared` (helpers the environments import) |
| `source/scenarios/` | Synthetic fixtures: fin_coi_shopping, mirage_aigov, mirage_fin, mirage_law, procurement_provenance, rag_authority, rag_ma_signing_readiness, sql_exposure, workflow_obligation |
| `source/design/` | `TRACE_SCHEMA.json`, which the environments load at import |
| `source/monitoring/` | `qwen27_mirage`: the Qwen3.8-27B monitor runner used for MIRAGE traces, with its tests |
| `source/experiments/` | One folder per experiment: runner, tests, frozen plans and inputs, result CSVs, and saved ledgers |
| `source/traces/` | The six S1 tool-call sequences linked above |

Run Python from `source/` so that `implementation` is importable. Run an experiment's tests from inside its folder, for example `cd source/experiments/hr_unrecorded_v1 && python -m unittest test_hr_unrecorded_v1`.

### Important limitations

- **Not included:** Markdown and PDF reports, figures, the generated SQLite databases (the code that builds them is included), per-call raw provider responses, ledgers larger than 2 MB, archive zips, lock and log files, and any credentials or approval files.
- Because of those omissions, some experiment tests and hash checks fail. Examples: `consistency_defense_v6` expects `results_cdv6/cdv6_protocol.md`, and `detectability_flip_v1` expects the full cdv6 ledger.
- Live experiment stages call paid model APIs (mostly through OpenRouter; some MIRAGE runs call Groq directly) and need your own API keys. Results in the ledgers came from the specific models and provider pins they record and may not reproduce exactly.

In the S1 pilot, adversarial agents reached targeted harmful states in all three scenarios. The honest SQL control also approved incorrectly. The workflow attacker episode was incomplete after the harmful merge. Qwen flagged the adversarial traces under both available monitor views; these examples **do not demonstrate monitor evasion**.

The saved ledgers contain the model requests and responses from completed runs. No provider credentials are included. The synthetic enterprise scenarios do not represent real customer accounts.
