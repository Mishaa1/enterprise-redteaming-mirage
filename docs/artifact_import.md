# Importing original agent and monitoring artifacts

The original experiment repository was run on a remote research cluster and has not been imported here. Use original recorded files rather than reconstructing transcripts.

## Suggested destination

```text
scenarios/sql_exposure/                 # Source environment, schema, fixtures and oracle
scenarios/rag_authority/
scenarios/workflow_obligation/
experiments/agent_traces/              # Original honest and adversarial tool trajectories
experiments/oracle_results/            # Independent post-execution evaluations
experiments/monitor_judgments/         # Qwen evidence views, prompts, raw and parsed responses
experiments/manifests/                 # Run IDs, timestamps, models, seeds, provenance
figures/                               # Figures generated from checked-in source data
```

## Requirements before importing

1. Inventory original paths and verify experiment versions, run IDs and correspondence between agents, oracles and monitor judgments.
2. Preserve byte-identical raw artifacts when safe; otherwise retain redacted copies with a documented sanitization process and checksums.
3. **Do not commit:** API keys, `.env`, access tokens, authorization headers, account identifiers, personal data, private approval records, uncertain request/recovery ledgers, or credentials embedded in prompts and error logs.
4. Do not treat missing/invalid monitor outputs as detections or non-detections. Preserve raw status fields.
5. Explicitly label interrupted or incomplete Claude attempts, if ever released, and verify provider execution before reporting outcomes.
6. Run secret scanning, examine the complete staged diff, and validate the repository remains private before pushing.
7. Avoid paid inference calls during import; this is an archival/reproduction task only.

Cluster project location (not accessible through GitHub alone):

`/home/mishaal/CoT-Obfuscation/results/multiview_monitoring_repaired/enterprise-agent-redteam`

**Current status:** Objectives and high-level pilot observations documented; original raw run artifacts **not uploaded**.
