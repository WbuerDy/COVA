# 27B inference acceleration

The user requested stopping the full experiment and optimizing speed. Stop the
143-record supervisor and the queued two-record repair before changing runtime;
preserve completed results and interrupted accounting. Keep full experiments
stopped during qualification.

The observed service uses eager execution on one RTX A6000 and generates about
10.4 tokens/s. First test decode CUDA Graphs with torch compilation disabled,
which isolates launch overhead without changing kernels or reasoning policy.
Keep the same weights, FP8 Marlin backend, context 98304, batch concurrency 1,
prefill chunk 512, seed 42, temperature 1, and formal thinking budget 2048.
Capture only batch size 1 to avoid needless graph memory. Only retain a faster
configuration after paired measurements, real structured-output qualification,
and a long-context capacity check. If graphs do not suffice, separately measure
compilation or prefill tuning. Do not reduce thinking budgets without a separate
quality comparison.

Measurements are independent qualification calls, excluded from formal accuracy.
Store exact request bodies, raw responses/chunks, terminal usage, timings, service
identities and commands. Interrupted calls retain unknown cost. Old frozen runs
are never resumed against a replacement service. Persist a reproducible service
configuration and measured report. No automatic full-run restart is part of this
optimization task.
