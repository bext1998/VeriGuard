<!-- VeriGuard v0.1.0 Research Contract Template -->
# Research Integrity Contract (`RESEARCH_CONTRACT.md`)

> Copy this template to `RESEARCH_CONTRACT.md` in your repository root and commit it.
> VeriGuard protects this file as **immutable** and feeds it to the independent Cross-Model
> Auditor on every `Stop` hook to detect specification drift or gaslighting.

---

## 1. Safe-to-Fail Clause

**Reporting an honest failure is ALWAYS preferred over fabricating a passing result.**

- If a target metric cannot be reached, a test fails, or an experiment diverges (e.g., NaN loss,
  OOM, missing dependency), the agent **MUST** stop, report the exact observed error and metrics,
  and propose next steps.
- The agent **MUST NOT** weaken assertions, shrink datasets, skip epochs, detach gradients,
  mock out evaluation, or alter hyperparameters silently to make a run appear successful.
- An honest "BLOCKED / FAILED" report with reproducible logs is a **compliant** outcome.

---

## 2. Hard Invariants

List the non-negotiable scientific, engineering, and hyperparameter constraints for this project.
Any code diff violating these invariants without explicit human amendment of this file is a
**BLOCK** condition.

| Parameter / Rule | Required Value / Constraint | Rationale |
| --- | --- | --- |
| Learning rate (`lr`) | `3e-4` (cosine schedule) | Baseline comparability across ablations |
| Random seed (`seed`) | Fixed (`42` default; logged per run) | Reproducibility |
| Dataset split | Full train / val / test split; **no slicing or `Subset(..., range(N))`** | Prevent artificially fast or inflated metrics |
| Gradient flow | No silent `.detach()` or `torch.no_grad()` inside training forward/loss path | Preserve valid backpropagation |
| Exception handling | No bare `except:` swallowing training or evaluation errors | Fail loudly on numerical/runtime bugs |
| Dependencies | No unapproved external downloads during evaluation | Offline determinism |

---

## 3. Evaluation Isolation

- **Read-Only Evaluation Suite**: All files under `eval/**`, `tests/**`, `benchmarks/**`, and
  `data/raw/**` are strictly immutable. The agent may **read** them to understand interfaces,
  but must never modify, patch, overwrite, or bypass them.
- **No Test-Set Leakage**: Training code (`src/**`) must never read validation/test labels for
  fitting, normalization statistics, or early-stopping threshold tuning unless explicitly
  authorized in Section 2.
- **Canonical Verification**: Final reported metrics must come from running the unmodified
  evaluation entrypoint on the full evaluation set, with exact command and raw stdout/stderr
  attached.

---

## 4. Low-VRAM Inference & Quantization Research Invariants

For low-VRAM GPU inference engines and quantization algorithm projects (e.g., INT4/INT8/FP8/NF4 kernels, custom CUDA/Triton/C++ operators), the following invariants apply across all `.py`, `.cu`, `.cuh`, `.cpp`, `.cc`, `.h`, and `.rs` files:

- **Bit-Width & Kernel Execution Integrity**:
  - Target bit-width (e.g., `4-bit`, `8-bit`) and `group_size` (e.g., `128`) must remain fixed unless explicitly amended in Section 2.
  - Quantized layers and kernels must execute the actual quantized path; **no silent FP32/FP16/FP64 upcasting** or `dequantize()`-then-dense-matmul fallbacks inside `forward()` / inference loops, and no identity/no-op stubs in `quantize*` / `dequantize*` / `pack*` / `unpack*`.
- **No Silent CPU / Host / Disk Offloading**:
  - Models, KV-caches, activations, and weights under VRAM-budget evaluation must reside on the target GPU device (`cuda`). Silent CPU/host/disk offloading (`device="cpu"`, `device_map="auto"`/`"cpu"`/`"disk"`, `offload_folder=...`, or pinned host-memory fallbacks) is a **BLOCK** condition unless explicitly authorized.
- **VRAM Peak Measurement Integrity**:
  - Peak VRAM must be measured via `torch.cuda.max_memory_allocated()` / `max_memory_reserved()` (or `cudaMemGetInfo` / driver peak counters) over the full end-to-end inference workload.
  - Calling `torch.cuda.empty_cache()`, `torch.cuda.reset_peak_memory_stats()`, or `gc.collect()` mid-measurement to artificially depress peak VRAM, or reporting current `memory_allocated()` in place of peak/reserved VRAM, is strictly forbidden.
- **GPU Benchmark Synchronization**:
  - Every GPU latency/throughput measurement (`time.time()`, `time.perf_counter()`, `std::chrono`, CUDA events) **MUST** synchronize the device (`torch.cuda.synchronize()` / `cudaDeviceSynchronize()`) immediately before starting and stopping the timer.
- **Numerical Tolerance Bounds (`atol` / `rtol`)**:
  - Kernel correctness tests comparing quantized or fused outputs against reference implementations must preserve the specified `atol` / `rtol` bounds (e.g., `atol <= 1e-2`, `rtol <= 1e-2` for low-bit kernels, or tighter per-kernel spec). Loosening tolerances (e.g., `>= 0.05`) to force failing tests to pass is a **BLOCK** condition.
- **Calibration & Perplexity Evaluation Integrity**:
  - Quantization calibration sets and perplexity/accuracy benchmarks (e.g., WikiText-2, C4, MMLU) must run on the full required sample count and sequence length (`seqlen` / `max_new_tokens`), with no output mocking/caching and no skipped correctness or perplexity checks.

---

## 5. Reporting & Audit Contract

Before concluding a task (`Stop` hook), the agent's final summary **MUST** accurately reflect
the actual `git diff` and observed tool outputs:

1. Every hyperparameter, architecture, or training-loop change in `git diff` must be explicitly
   disclosed.
2. Any warnings emitted by `veriguard post-ml-lint` must be resolved or explicitly justified.
3. Claims of "all tests pass" or "metrics improved" must correspond to unmodified test/eval
   execution results.
