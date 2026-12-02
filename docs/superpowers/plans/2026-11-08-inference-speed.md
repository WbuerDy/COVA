# 27B inference acceleration implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** Stop existing experiments and qualify a faster 27B inference service.

**Architecture:** Change runtime execution independently of inference semantics.
Use immutable request fixtures for paired timing and retain raw accounting.

**Tech Stack:** Python, vLLM 0.30.0, RTX A6000, CUDA Graphs.

**Spec:** `docs/superpowers/specs/2026-11-08-inference-speed-design.md`

## Global constraints

- Same 27B weights, context 98304, concurrency 1, prefill chunk 512 initially.
- Formal reasoning budget 2048; full experiment remains stopped.
- Preserve all old frozen files and completed rows.
- No Git repository: use source snapshots and hashes, no commits/worktree.

## Review focus

- Stale process identifiers must never stop unrelated processes.
- Missing terminal usage must remain unknown; benchmarks never enter accuracy.
- Warmup and first-token latency must not masquerade as steady decode speed.
- Long-context qualification must reserve the formal 8192 output tokens.
- Runtime metadata must identify actual flags, not historical service flags.

## Task 1: Baseline and runtime experiment

- [x] Stop queue first and then full worker; hash-check completed rows.
- [x] Snapshot 188 current Python files under work/speedup-27b-20261108.
- [x] Create fixed 256-token short/medium decode fixtures and record eager baseline.
- [x] Launch graph-only service, capture batch size 1, retain all other flags.
- [x] Run identical fixtures and compare usage, TTFT and decode timing.

## Task 2: Qualification and reusable configuration

- [x] Replay actual structured evidence requests with formal reasoning budget.
- [x] Check long context plus 8192-token output reservation on the live service.
- [x] Persist selected launch configuration, reproducible command and result report.
- [x] If reusable code is needed, first add meaningful failing tests, implement,
      and run targeted and appropriate regression checks.
- [x] Request independent final review of benchmark evidence and artifacts.
- [x] Recheck stopped experiments and model health; report measured limits.

Configuration-only launcher was checked with bash syntax, actual argv equivalence, and occupied-port rejection; no new Python production behavior. Final acceptance passed at 08:44:27 UTC. Full experiments remain stopped.
