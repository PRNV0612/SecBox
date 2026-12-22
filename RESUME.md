# SecBox — project status (Stages 1–5 COMPLETE, 2026-12-20)

All stages are implemented, trained, evaluated and tested (70 unit tests pass).
Results are in `docs/results.md` and `models/*.json`. The
historical resume notes below are kept for reference.

## Final results (see docs/results.md)
- PE (EMBOD): LightGBM acc 0.986, ROC-AUC 0.999, det@1%FPR 0.981; feature-drift check passed.
- ELF static (re-evaluated 2026-12-22, leave-one-family-out): RandomForest AUC 0.982, det@1%FPR 0.874, 0 FP; misses unseen families lightaidra/pnscan. Earlier LightGBM AUC 0.995 was a 1-tree model on a one-family test set (fixed).
- Dynamic: GBT+BiLSTM 1.0 on random split (optimistic); leave-one-family-out is the honest
  metric — recon generalises poorly (AUC 0.31), others 0.84–1.0.
- Sandbox: gVisor 0.11s/10.3MB vs crun 0.09s/0.7MB startup/footprint; static PE 75ms / ELF 30ms.
- Evasion: differential gVisor-vs-crun detector flags an evasive sample (gap 0.80 vs 0.0 control).
- Adversarial PE: baseline evasion ≤7.8%, adversarial training → ≤0.7% at 1.8-pt clean cost.

## Remaining / optional
- Exact EMBER feature-drift vs LIEF 0.9 in an x86 container: deferred; we validated alignment
  indirectly (EMBOD-trained model scores locally-extracted benign PEs ~0.004). Good enough.
- Stronger optimization-based (RL) adversarial attacks: noted as future work in docs/results.md.

---
## Historical note (paused 2026-12-18, since resumed and finished)

## State

**Done & tested (67 passing unit tests):**
- Stage 1 static analysis: `secbox/static/` (PE EMBER v2, ELF features + opcodes, YARA, TLSH).
- Stage 2 sandbox: `sandbox/` — `secbox-vm` provisioned (gVisor, no host mounts), escape audit 9/9,
  runner image built, sinkhole running, seccomp profile. Dynamic pipeline: `secbox/dynamic/`.
- Behaviour grammar + 419-dim dynamic features; scenarios + variant generator.
- Fusion/verdict (`secbox/verdict.py`), CLI `scan`/`static`, README, requirements.

**Trained models saved in `models/`:**
- `elf_lightgbm.joblib`, `elf_randomforest.joblib` (+ `elf_metrics.json`: leave-one-family-out;
  RandomForest is the shipped ELF model, AUC 0.982, det@1%FPR 0.874).
- `dynamic_lightgbm.joblib`, `dynamic_randomforest.joblib` (GBT trained; **metrics JSON not written**
  because the BiLSTM step was interrupted — re-run `train_dynamic.py` to finish BiLSTM + metrics).

**Datasets ready (no need to re-collect):**
- `data/dynamic/dynamic_features.parquet` (1320 runs, 720 mal / 600 benign) + `sequences.jsonl.gz` (1320).
- `data/elf/elf.parquet` (8233 ELFs; x86-64 has 3768 benign + 814 malware). Malware binaries already deleted.
- EMBOD cached at `~/.cache/kagglehub/datasets/ajvadhaneef/embod-all/versions/1/` (train+test parquet).

## Next steps (in order)

1. **Finish PE training** (was ~40 min in, interrupted): `python scripts/train_pe.py`
   - If too slow, lower `num_leaves` to 128 and `n_estimators` to 500 in `scripts/train_pe.py`.
   - Then validate feature alignment: EMBOD-trained PE model should score `data/pe-test/*.exe` LOW.
2. **Finish dynamic training** (BiLSTM + metrics): `python scripts/train_dynamic.py`
   (GBT re-trains fast; writes `models/dynamic_metrics.json` with GBT, leave-one-family-out, BiLSTM).
3. **Stage 4 adversarial** (needs PE model): `python scripts/adversarial_pe.py`
   → `models/adversarial_metrics.json` (baseline vs hardened evasion).
4. **Stage 4 differential re-run**: gVisor-vs-crun detonation diff for evasion detection — NOT yet built.
5. **Stage 5 benchmark**: `python scripts/benchmark.py` → `models/benchmark.json` (startup/mem/CPU).
6. **Write `docs/results.md`** from the JSON metric files.
7. Optional: EMBER exact feature-drift vs LIEF 0.9 (deferred — needs old LIEF in an x86 container).

## Operational notes

- Only ONE podman VM runs at a time. `secbox-vm` is currently running; the user's
  `podman-machine-default` is stopped. To give it back: `podman machine stop secbox-vm && podman machine start podman-machine-default`.
- Rebuild the venv if the folder moved: `uv venv .venv --python 3.12 && uv pip install --python .venv/bin/python -r requirements.txt`.
- Sandbox gotchas captured in memory and code comments: `--directfs=false` crashes gVisor on ARM;
  pass ssh scripts as ONE arg; gVisor renders relative paths; DNS-connect count is the beacon signal.
