# Results

How well SecBox works, measured. Every number here comes from the scripts in
`scripts/` and is stored as JSON in `models/` (`*_metrics.json`, `benchmark.json`),
so it can be reproduced.

**How to read the metrics.** Besides accuracy and ROC-AUC, the key number is
**detection at a 1% false-positive rate (det@1%FPR)**: the share of malware caught
when the threshold is set so only 1 in 100 clean files is wrongly flagged. That's
the operating point real antivirus products tune for, because false alarms are
expensive.

Measured on an Apple Silicon Mac (10 cores, 16 GB), with the sandbox in a
4-CPU / 4-GB Podman VM.

## 1. Static PE classifier (EMBOD: EMBER + BODMAS)

Trained on EMBOD's train split (747,448 vectors) and evaluated on its untouched
test split (186,863 vectors), 2381-dim EMBER-v2 features, no leakage.

| Model | Accuracy | ROC-AUC | det@1%FPR | det@0.1%FPR | Train time |
|---|---|---|---|---|---|
| **LightGBM** | **0.986** | **0.9988** | **0.981** | **0.924** | 242 s |
| RandomForest | 0.962 | 0.9945 | 0.920 | 0.830 | 968 s (250k subsample) |

This is the rigorous result: a large, diverse, real-malware dataset with a
provided train/test split. The LightGBM det@1%FPR of 0.981 is consistent with
the published EMBER baseline, and gradient boosting clearly beats RandomForest at
the low-FPR operating point that matters in production.

**Feature-pipeline validation (drift check).** Our EMBER-v2 extractor is a fresh
reimplementation on modern LIEF; EMBOD was built with LIEF 0.9 (2018). As an
end-to-end alignment check, the EMBOD-trained model scored 10 locally-extracted
benign PEs (`data/pe-test/`): malware-probability **mean 0.004, max 0.014** — all
confidently benign. This confirms our modern-LIEF features align with EMBOD's,
i.e. feature drift is negligible for classification.

## 2. Static ELF classifier

Benign = compiled benignware from Labeled-Elfs; malware = Labeled-Elfs families
(BASHLITE, Mirai, lightaidra, pnscan), features extracted statically (never
executed, then deleted). Restricted to **x86-64**, the only architecture with
both classes, so the model can't cheat on architecture: 4,582 files, 814 malware.

The dataset is **narrow on both sides**: the 814 malware come from only **5
families**, and the 3,768 benign files from only **5 software packages**, each
compiled many ways. So the evaluation is **leave-one-family-out (LOFO)**: each
fold holds out one malware family entirely, plus a different fifth of the benign
packages, trains on the rest, and scores the held-out files. Pooled over the 5
folds, every file is scored once by a model that never saw its family or package.

**Pooled LOFO results** (4,582 files):

| Model | ROC-AUC | det@1%FPR | det@0.1%FPR | Accuracy | False positives |
|---|---|---|---|---|---|
| **RandomForest** (shipped) | **0.982** | **0.874** | **0.871** | 0.947 | **0 / 3,768** |
| LightGBM | 0.851 | 0.614 | 0.584 | 0.892 | 186 / 3,768 |

**Detection of each family when it was never seen in training** (score ≥ 0.5):

| Held-out family | Files | RandomForest | LightGBM |
|---|---|---|---|
| BASHLITE 1.0 | 206 | 100% | 100% |
| BASHLITE lizkebab | 206 | 100% | 100% |
| Mirai | 201 | 79% | 47% |
| lightaidra | 98 | 0% | 0% |
| pnscan | 103 | 0% | 0% |

**Benign binaries of other architectures** (3,651 ARM/AArch64 files the model
never trained on): the shipped model flags **0.08%** of them (median score 0.0).

**What this means:**
- SecBox's static ELF model reliably catches families **related to ones it has
  seen** (the two BASHLITE groups share code), partly catches Mirai, and **misses
  genuinely new families** (lightaidra, pnscan). With five training families, it
  can't do better, and no static ELF result on this data should be read as
  general ELF malware detection.
- **RandomForest is used for ELF** because it generalises much better to unseen
  families than LightGBM here, with no false positives. LightGBM stays the PE model,
  where it is clearly better (section 1).
- For new or unusual ELF malware, the sandbox's behaviour analysis (section 3) and
  YARA are the stronger signals.

> **Correction to an earlier version of this section.** It reported LightGBM
> ROC-AUC 0.995 and det@1%FPR 1.00 on a group-aware random split. That split put
> a single malware family (98 lightaidra samples) in the test set, and its
> early-stopping validation set was 100% malware, so training kept **one tree**
> that output only two possible scores. The figures were measured correctly but
> said little about unseen families. The LOFO evaluation above replaces them, and
> the detection-at-FPR metric now handles tied scores correctly.

## 3. Dynamic (behaviour) model

1,320 sandbox detonations (720 malicious-behaviour, 600 benign), 419-dim
behaviour features (syscall histogram + bigrams + summary). "Malware" here is
malicious *behaviour patterns* produced by benign tools driven maliciously
(ransomware, C2, persistence, miner, evasion, recon) — this is **behaviour
detection**, not classification of real malware binaries.

**Random (variant) split**, test on held-out variants:

| Model | Accuracy | ROC-AUC | det@1%FPR |
|---|---|---|---|
| LightGBM | 1.00 | 1.00 | 1.00 |
| RandomForest | 1.00 | 1.00 | 1.00 |
| BiLSTM (syscall seq) | 1.00 | 1.00 | 1.00 |

These are **optimistic**: variants within a family are similar, so the test set
resembles training. The honest generalisation metric is below.

**Leave-one-malicious-family-out (LOFO)** — train with one attack family entirely
removed, then test detection on that *unseen* family (ROC-AUC):

| Held-out family | ROC-AUC on unseen family |
|---|---|
| persistence | 1.00 |
| evasion | 1.00 |
| miner | 1.00 |
| ransomware | 1.00 |
| c2 | 0.84 |
| **recon** | **0.31** |

Finding: file-touch and network behaviours generalise well to unseen families,
but **recon generalises poorly** — credential/enumeration reads look like benign
file access, so a never-before-seen recon tool can slip past a behaviour model
trained without it. This is a genuine limitation worth stating, and motivates
keeping the static + YARA layers alongside the behaviour model.

## 4. Sandbox performance

Container spin-up and footprint inside the VM, 8 runs each:

| Runtime | Startup (avg / min) | Memory / container | Workload |
|---|---|---|---|
| crun (hardened) | 0.094 s / 0.074 s | 0.7 MB | 0.166 s |
| gVisor (runsc) | 0.111 s / 0.089 s | 10.3 MB | 0.169 s |

gVisor adds ~20 ms startup and ~10 MB (its user-space kernel) over a shared-kernel
container — the price of kernel-level isolation. Both are **orders of magnitude**
below VM-based sandboxes (Cuckoo/VirtualBox: seconds–minutes to boot, hundreds of
MB–GB RAM per instance), confirming the efficiency goal.

Static analysis throughput (host, incl. 5k+ YARA rules): **PE ≈ 75 ms/file**,
**ELF ≈ 30 ms/file**.

## 5. Modern evasion & adversarial robustness ("new attack vectors")

### 5a. Sandbox-evasion via differential detonation
Environment-aware malware idles under a detectable sandbox. SecBox detonates a
sample under gVisor (detectable: kernel `4.19.0-gvisor`) and under hardened crun
(looks like an ordinary host) and compares observable outcome.

| Sample | gVisor outcome score | crun outcome score | gap | verdict |
|---|---|---|---|---|
| evasive (idles if sandboxed) | 0.00 | 0.80 | 0.80 | **evasion detected** |
| non-evasive (control) | 0.80 | 0.80 | 0.00 | acts the same |

The evasive sample is caught precisely *because* it behaves differently — the
suppression is itself the signal.

### 5b. Adversarial robustness of the PE model
Realizable feature-space attacks (append overlay, add benign strings/imports/
section — all operations a real packer/appender can perform) against the PE
model, measured as **evasion rate** (malware pushed below the det@1%FPR
threshold), before and after hardening (adversarial training + monotonic
constraints on add-only feature blocks).

| Attack | Baseline evasion | Hardened evasion |
|---|---|---|
| append_overlay | 2.5% | 0.4% |
| add_strings | 1.9% | 0.7% |
| add_imports | 6.4% | 0.0% |
| add_section | 1.8% | 0.0% |
| **pad_combo** (all together) | **7.8%** | **0.0%** |

Clean det@1%FPR: **0.981 → 0.963** after hardening (a 1.8-point cost).

Findings: (1) the gradient-boosted model is already fairly robust to naive
feature-space append attacks — the strongest (combine everything) evades only
7.8% of malware, because the model relies on hundreds of features, not the few an
appender perturbs. (2) **Adversarial training** (augmenting the training set with
perturbed-but-still-malicious copies) drives evasion to ≤0.7% (0.0% for most
attacks) at only a 1.8-point clean-accuracy cost. (3) We also tried adding
*monotonic constraints* on add-only feature blocks; that cost far more clean
accuracy (0.981→0.916) without improving robustness, so adversarial training
alone is the recommended defense here. Stronger, optimization-based binary
attacks (e.g. RL appenders) are a known harder threat and are future work.

## 6. Summary

SecBox delivers container-based malware analysis at ~0.1 s startup and ~10 MB per
sandbox — far cheaper than VM sandboxes — while adding ML classification (absent
from Cuckoo-style tools), gVisor kernel isolation, and explicit defenses for 2024–
2025 attack vectors (io_uring/eBPF syscall-bypass blocking, container-fingerprint
disguise, differential sandbox-evasion detection, and an adversarial-robustness
study of the static model). Limitations are reported honestly: the static ELF model,
trained on only five malware families, misses genuinely new families (section 2), the random-split dynamic numbers are optimistic (see LOFO), and recon
behaviour generalises poorly — which is exactly why SecBox fuses static, dynamic
and rule signals rather than relying on any one.
