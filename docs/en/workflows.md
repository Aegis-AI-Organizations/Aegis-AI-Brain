# The Aegis AI Brain (Orchestrator)

The Brain is the orchestrator of the Aegis platform. It serves gRPC to the Gateway, persists state in PostgreSQL and drives the worker fleet through Temporal workflows.

## Architecture (MVP v2)

1. **gRPC server (`aegis.v2`)**: receives requests from the API Gateway.
2. **PostgreSQL**: persists scans, findings, evidence, users and billing.
3. **Temporal client**: launches workflows on `BRAIN_TASK_QUEUE`; workers poll their own queues.

## Scan workflow

`StartScan` launches `GraphDrivenPentestWorkflow` (the legacy `PentestWorkflow` also exists). The sandbox is **provisioned before** the attacks, not in parallel:

1. Select targets from the Neo4j topology and build the sandbox topology and descriptors.
2. `CreateSandbox` on the Deployer (`aegis-war-room-<scan_id>`), then `SeedTargetDatabases` for PostgreSQL targets.
3. Deterministic checks on the Pentest worker (`run_targeted_pentest`).
4. Agent Crew (`run_crew_pentest`) for planning and reporting.
5. Validate and deduplicate proofs, store findings, add remediation text, persist the PDF report.
6. `DestroySandbox` cleanup.

| Service | Queue | Registered work |
| --- | --- | --- |
| Brain | `BRAIN_TASK_QUEUE` | Both scan workflows and Brain-owned activities |
| Pentest | `PENTEST_TASK_QUEUE` (or `GRAPH_PENTEST_TASK_QUEUE`) | `run_pentest`, `run_targeted_pentest` |
| Crew | `CREWAI_TASK_QUEUE` | `run_crew_pentest` |
| Deployer | `DEPLOYER_TASK_QUEUE` | `CreateSandbox`, `DestroySandbox`, `SeedTargetDatabases` |
| Ingest | `INGEST_TASK_QUEUE` (fixed) | `IngestTopologyWorkflow` |

`CREWAI_REQUIRED` defaults to false. Even when true, `COMPLETED` does not prove a real model run: the Crew returns `COMPLETED` with a fallback error code when Ollama is unreachable. Inspect `error_code` and the report content as well as the status.

## Post-payment Client Onboarding (MVP)

Administrators onboard a customer after payment. The owner stays inactive until the invitation is redeemed.

1. The Gateway calls `OnboardCompany`; admin and superadmin are the roles that can use it through the Gateway.
2. The `Company` record and an inactive owner in `pending_activation` are created.
3. A one-time invitation token (`aegis_inv_` prefix) is hashed, stored with a 72-hour expiry and e-mailed when e-mail delivery is enabled and configured; delivery is best effort.
4. The response returns company and owner identifiers, not credentials or a deployment token.
5. `SetupPassword` validates the unused, unexpired invitation, activates the owner and creates the session tokens.
6. During activation the Brain generates the initial `ag_` deployment token, stores only its hash and returns the clear value once.

## Scope of network access

The Brain runs in `aegis-system`. Which components may reach PostgreSQL is declared in network policies that allow the Gateway, the Brain and Temporal; whether they are enforced depends on the cluster. See [network policies](../Infra/cilium-network.md).
