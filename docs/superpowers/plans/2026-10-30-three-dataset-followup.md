# Deferred three-dataset follow-up

User instruction: after the active143 experiment finishes, run all other datasets. Preserve the active frozen run and its processes unchanged.

The queue waits for the143 lifecycle to complete and verifies143 validated model-response records. It then executes fresh, audited static collection for SolidiFI350, DAppSCAN59 and ZKP225; no old partial run is called complete. Dataset preparation checks hashes, record IDs, counts, source integrity, tool archives and labels. Collection uses bounded per-tool runtimes and workspace-local caches.

The three GPU inference runs use a frozen snapshot of the same source-first/native-routing model workflow, full source, per-sample total budget1048576, max output4096 and max context98304. SolidiFI keeps its seven native categories and taxonomy review. DAppSCAN retains all annotated SWC sets: single-label membership hit is reported as set-hit rate, with59 contracts in the annotated denominator; do not relabel it ordinary single-label accuracy. ZKP uses seven explicit SWCs. No truth labels enter inference.

Queue stages: waiting_for_143 -> collecting_static -> preflight -> waiting_for_gpu -> starting_services -> SolidiFI -> DAppSCAN -> ZKP -> completed. After143 exits, its existing supervisor releases its services. The queue launches new owned services, records their identities, waits for health, and releases only those processes after finishing. Other users' GPU processes are never stopped. An unavailable GPU leaves the queue waiting; infrastructure failures write a terminal error rather than silently skipping data or retrying unknown-cost model calls.

- [x] Deferred static collector/exporter and integrity tests.
- [x] Label-set evaluator and denominator/cost tests.
- [x] Queue runner with prerequisite gate, live progress and frozen hashes.
- [x] Final tests, read-only review, freeze, and launch queue; prerequisite143 was already completed at launch.

Current143 output: experiment_results/joint-7b-143-v6-20261030-084806. Follow-up outputs are independent and cannot overwrite that run.

Large-source validation: zk0211 sourcebytes145362 unchanged, all2290facts/refs round-trip exactly; view360687 ->85692tokens, finalreserved94313/98304. Only large unknown-fact metadata uses reversible descriptor/reference tables. Post-collection preflight still verifies every actual candidate set before any follow-up GPU calls. All three new datasets enable taxonomy review so every configured target category is eligible; the active143 frozenrun is unchanged.

Runtime evidence: current143 completed2026-10-30T09:31:53Z with143validatedresponses, accuracy65.03%, statuses128ok/9incomplete/6failed, zero unknown-usagecalls. Follow-up supervisor3913075 launched2026-10-30T11:29:20Z and entered collecting_static. Frozen258tests passed. Queue output: experiment_results/queued-three-v6-20261030-090745. The634 experiments remain in progress; only143 is complete.
