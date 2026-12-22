# SecBox — Concepts, Design Choices, and How to Use It

A plain-English companion to the code. Part 1 explains the engineering ideas.
Part 2 explains *why* we picked each model/tool over the alternatives. Part 3 is
a step-by-step guide for someone new to run the whole thing.

---

## Part 1 — The engineering concepts, in plain terms

### 1.1 The core problem

We want to answer one question about a file: **"is this malware?"** — and do it
*cheaply and fast*. The classic way (spin up a full Windows virtual machine, let
the malware run for 5 minutes, watch what it does) is accurate but heavy: gigabytes
of RAM, minutes per sample. The goal here is to get most of that
signal for a tiny fraction of the cost.

We attack the problem from two angles at once. This is called **hybrid analysis**:

- **Static analysis** — study the file *without running it*. Like judging a parcel
  by its shape, weight, and X-ray without opening it. Fast, safe, but a clever
  attacker can disguise the outside.
- **Dynamic analysis** — actually *run* the file in a safe cage and watch its
  behaviour. Like opening the parcel inside a bomb-disposal chamber. Slower, and
  you need the cage to be truly escape-proof, but behaviour is hard to fake.

Using both covers each one's blind spot. That's the whole architecture.

### 1.2 Feature engineering — turning a file into numbers

Machine-learning models don't understand "an .exe file." They understand a list of
numbers (a **feature vector**). So the first real engineering job is: *how do you
boil a messy binary file down to a fixed-length list of numbers that captures what
matters?*

For Windows PE files we reimplemented the **EMBER** feature set — a well-known
academic standard — which produces **2,381 numbers** per file. Examples of what
those numbers measure:

- **Byte histogram** — how often each of the 256 possible byte values appears.
  Packed/encrypted malware has an unusually "flat" histogram.
- **Entropy** — a measure of randomness. High entropy = compressed or encrypted =
  a common hiding tactic. We compute both overall entropy and a 2-D
  "byte-vs-entropy" histogram.
- **Imports** — which Windows functions the file asks for (e.g. `CreateRemoteThread`,
  used for code injection). We don't store the names (infinite possibilities); we
  use a trick called **feature hashing** to squash any name into a fixed number of
  slots.
- **Header fields, section names, string statistics, presence of a certificate**, etc.

For Linux ELF files we built our own **1,836-number** vector in the same spirit,
plus one clever addition: **architecture-neutral opcodes**. Linux malware comes in
x86, ARM, MIPS (routers, IoT). Rather than train three separate models, we map the
raw CPU instructions of all architectures onto **16 shared categories** (arithmetic,
memory, control-flow, crypto-ish, …). So "a loop that XORs memory" looks the same to
the model whether it's an Intel server or an ARM router camera.

**Key idea:** feature engineering is where domain knowledge lives. The model is only
as smart as the numbers you feed it.

### 1.3 Three cheap "non-ML" signals we also compute

Not everything needs machine learning. We also run three classic techniques because
they're fast and explainable:

- **YARA rules** — human-written pattern rules ("if the file contains this string
  AND this byte pattern, flag it"). We ship ~5,000 community rules (YARA-Forge) plus
  10 we wrote for 2024–25 Linux threats (fileless `memfd` execution, `io_uring`
  evasion, `LD_PRELOAD` rootkits, cryptominers, IoT botnets). YARA is the
  "known-bad fingerprint" layer.
- **TLSH (fuzzy hashing)** — a normal hash (MD5) changes completely if you flip one
  byte, so attackers defeat it trivially. A *fuzzy* hash stays similar when the file
  is only slightly changed, so it catches **variants** of known malware.
- **Shannon entropy** — the randomness measure mentioned above, used both as an ML
  feature and as a standalone red flag.

### 1.4 The sandbox — how we run malware without getting infected

This is the part you specifically cared about: **the host kernel must not be
exposed, and nothing on your Mac can be touched.** Here's the layered defense
("defense in depth" — never rely on a single wall).

Think of it as nested boxes:

```
  Your Mac (macOS)
   └── a dedicated lightweight Linux VM  (secbox-vm)  ← wall 1: a separate kernel
        └── gVisor "fake kernel" (runsc)              ← wall 2: a software kernel
             └── a locked-down container               ← wall 3: the cage itself
                  └── the malware sample
```

- **Wall 1 — the VM.** The sandbox runs inside its own small Linux VM, and we build
  that VM with **no folders from your Mac mounted into it**. Even if malware breaks
  all the way out of the container, it lands in a throwaway Linux VM that literally
  cannot see your files. (A setup script *refuses to run* if it detects any host
  folder was mounted — fail-safe by default.)

- **Wall 2 — gVisor.** Normally a container shares the real Linux kernel; one kernel
  bug and the malware is out. **gVisor** is a "kernel written in software" that sits
  between the malware and the real kernel. The malware's system calls hit gVisor,
  not the real thing. This dramatically shrinks the attack surface. It also gives us
  a *bonus*: because gVisor sees every system call anyway, we can log them
  **invisibly** — the malware can't tell it's being watched (no debugger attached,
  nothing to detect).

- **Wall 3 — the container lockdown.** The container runs:
  - read-only filesystem (can't modify itself),
  - all Linux "capabilities" dropped (no admin powers),
  - `no-new-privileges` (can't escalate),
  - as an unprivileged user (`deploy`), never root,
  - with no access to `io_uring` or `bpf` — two syscall families modern malware
    uses to slip past monitors. gVisor doesn't offer them to the sample, and the
    VM kernel has them switched off as a second layer,
  - with memory/process/time limits (can't exhaust the machine),
  - with **no network**, or a fake internal network (a "sinkhole") that captures the
    malware's calls home but has no route to the real internet.

- **The proof.** `escape_audit.sh` actually *tries* 9 known escape tricks under this
  exact profile and fails if any succeeds. All 9 are blocked. We don't just claim
  it's safe — we test it.

**Key idea:** security is layered and *verified*, not assumed. Each wall is useless
alone; together they're very strong.

### 1.5 Reading behaviour — the "behaviour grammar"

When a sample runs, gVisor logs its **system calls** — the requests it makes to the
OS ("open this file", "connect to this address", "delete this file"). A raw log is
thousands of cryptic lines. We turn it into meaning two ways:

1. **A behaviour grammar** — human-readable rules over syscall patterns. E.g. "opened
   many files in the user's documents folder, then wrote high-entropy data over them,
   then deleted the originals" → *ransomware behaviour*. These rules are explainable:
   a verdict can say *why*.
2. **An ML model over the syscall sequence** (see BiLSTM below) — learns subtler
   patterns the hand-written rules miss.

> **Honesty note:** our dynamic model was trained on *benign programs driven into
> malicious behaviour patterns*, not on live malware binaries (running real malware
> even in a sandbox is a separate risk we chose not to take for the dynamic training
> set). So it detects **behaviour patterns**. This is stated plainly in EVALUATION.md —
> a limitation we disclose rather than hide.

### 1.6 The ML pipeline — and the traps we avoided

Training a classifier sounds simple ("show it good and bad examples"), but the
*evaluation* is where most malware papers quietly cheat. We were careful:

- **Train/test split** — you train on one set of files and test on a *different*
  set, so you measure genuine generalization, not memorization.
- **Data leakage / group-aware splits** — malware comes in families (lots of
  near-identical variants). If a variant of family X is in training *and* its sibling
  is in the test set, the model looks brilliant but has really just memorized the
  family. We split **by family/group** so the test set contains families the model
  never saw. This is less flattering and more honest.
- **Leave-One-Family-Out (LOFO)** — we go further: hide an entire malware family at
  training time, then test on it. This simulates a *brand-new* threat. Our recon
  detector scored poorly here (AUC 0.31) — and we **report that** as a real
  weakness rather than burying it.
- **Detection at a fixed false-positive rate** — "99% accuracy" is meaningless if
  1% of *clean* files get flagged (a company with 100,000 files would see 1,000 false
  alarms daily). So we report **"detection rate at 1% false positives"** — the metric
  defenders actually care about. Our PE model catches 98.1% of malware while
  wrongly flagging only 1% of clean files.

### 1.7 The fusion layer — combining the signals

Finally, a **fusion** step (`verdict.py`) combines everything into one answer:
the static ML score, the dynamic ML score (if detonated), and a **rule floor** —
if YARA or the behaviour grammar fires something severe, the verdict can't be talked
down below a certain level no matter what the ML says. The output is a JSON verdict
with a label, a score, and **human-readable reasons**. Explainability was a design
goal: an analyst should see *why*, not just a number.

### 1.8 Adversarial robustness — attackers fight back

Modern attackers don't just write malware; they *tweak* it specifically to fool ML
detectors (append junk, add fake imports, pad sections). We built this into the
evaluation:

- We wrote **attacks** that modify a malicious file to lower its score (e.g.
  `append_overlay`, `add_imports`, `pad_combo`).
- We measured how often each attack *evaded* the model (up to ~7.8%).
- We then did **adversarial training** — folding those tricked examples back into
  training so the model learns to resist them. Evasion dropped to ≤0.7%, at the cost
  of only ~1.8 points of clean accuracy. A documented, measured trade-off.

---

## Part 2 — Why these models/tools, and not the alternatives

### 2.1 Why LightGBM for the static classifier (vs. a deep neural net / SVM)

| Option | Why not (here) |
|---|---|
| **Deep neural network** | Needs huge data + GPU, slow to train, and — crucially — it's a black box. For 2,381 hand-built tabular features, it doesn't beat trees and is far harder to explain or ship "lightweight." |
| **SVM** | Doesn't scale to ~1M samples; kernel methods get painfully slow and memory-hungry at that size. |
| **Plain logistic regression** | Too simple — can't capture the non-linear interactions between features. |
| ✅ **LightGBM (gradient-boosted trees)** | *The* standard for tabular data. Fast to train (minutes, CPU-only), tiny model file, naturally handles mixed feature scales, gives **feature-importance** (explainability), and is what "lightweight" demands. It's also what the original EMBER paper used, so results are comparable. |

**This directly serves the project's goal** — "efficient and lightweight." A GPU-hungry
transformer would work against that goal.

### 2.2 Why also RandomForest?

As a **baseline/sanity check**. If a simpler, older model (RandomForest) is close to
LightGBM, you've shown the problem isn't trivial *and* you have a fallback that needs
no special library. It also doubles as a second opinion in fusion. (Result: RF 92%
vs LightGBM 98.6% — LightGBM clearly earns its place, but RF confirms the pipeline
is sound.)

### 2.3 Why BiLSTM for the behaviour model (vs. a Transformer)

System calls are a **sequence** — order matters ("open then encrypt then delete" ≠
"delete then open"). Sequence models:

| Option | Why not (here) |
|---|---|
| **Transformer** | Data-hungry and overkill for our dataset size; would overfit and isn't "lightweight." |
| **Plain RNN** | Forgets long-range context (the vanishing-gradient problem). |
| ✅ **BiLSTM** | Reads the syscall sequence **both directions**, remembers long-range patterns, trains fine on a modest dataset and a CPU. Right-sized for the job. |

We run it *alongside* a gradient-boosted model on summary features, so we get both
"the shape of the whole run" (trees) and "the order of events" (BiLSTM).

### 2.4 Why gVisor (vs. plain Docker / vs. a full VM)

| Option | Trade-off |
|---|---|
| **Plain Docker/container** | Shares the real kernel — one kernel exploit and the malware is on the host. Too risky for detonating malware. |
| **Full VM per sample** (classic sandbox) | Very strong isolation, but heavy: GBs of RAM, seconds-to-minutes to boot. Fights the "lightweight" goal. |
| ✅ **gVisor (runsc)** | A **software kernel** between malware and the host → container-level speed with much VM-level safety. Starts in ~0.1s, ~10MB. And it gives us free, invisible syscall logging. We still wrap it in a throwaway VM with no host mounts for a second wall. |

This is the single most important design choice for hitting *both* "safe" and
"lightweight" at once.

### 2.5 Why TLSH (vs. MD5/SHA fingerprints)

MD5 identifies a file *exactly* — change one byte and it's a stranger. Attackers
flip bytes on purpose. **TLSH** produces *similar* hashes for *similar* files, so it
recognizes the thousandth variant of a known malware family. It complements ML: ML
generalizes to unseen patterns; TLSH nails near-duplicates cheaply.

### 2.6 Why containers at all / why Podman (vs. Docker Desktop)

Containers give us a reproducible, disposable, resource-capped execution unit — the
natural "cage." On macOS we use **Podman** because it's **rootless and daemonless**
(no always-running privileged background service — a smaller attack surface), it's
open-source, and it drops cleanly into a dedicated VM we fully control.

### 2.7 Why EMBER features (vs. inventing our own PE features)

EMBER is a **published, peer-reviewed standard**. Reusing it means (a) our numbers
are credible, (b) our results are directly comparable to prior work, and (c) we don't
reinvent years of domain knowledge. We *did* reimplement it on a modern parsing
library (LIEF) because the original is years old — that modernization is part of the
"optimize for new attack vectors" brief.

---

## Part 3 — Step-by-step: how another user runs SecBox

### Prerequisites

- **macOS** (Apple Silicon or Intel) for the sandbox part. The *static* analysis runs
  on any OS (macOS/Linux/Windows); only the *detonation* needs the Podman VM.
- **Python 3.12**
- **Podman** (`brew install podman`) — only needed for dynamic detonation.
- (Optional) a **Kaggle account/API key** — only if retraining the PE model from the
  EMBOD dataset. Not needed to *use* the shipped models.

### Step 1 — Install the Python side

```bash
cd ~/Desktop/projects/secbox
uv venv .venv --python 3.12
uv pip install --python .venv/bin/python -r requirements.txt
```

(If you don't use `uv`, a normal `python3.12 -m venv .venv && .venv/bin/pip install -r requirements.txt` works too.)

### Step 2 — The fastest thing: a static scan (no VM needed)

Look at any PE or ELF file without running it:

```bash
.venv/bin/python -m secbox.cli static /path/to/sample.exe
```

This prints a JSON report: hashes, entropy, imports, YARA hits, TLSH, and feature
summaries. Add `--no-yara` to skip rules, or `--out report.json` to save to a file.

### Step 3 — A full ML verdict (still no VM)

```bash
.venv/bin/python -m secbox.cli scan /path/to/sample.exe
```

This runs static features through the trained ML model and prints a **verdict**
(label + score + reasons). This uses the pre-trained models already in `models/`.

### Step 4 — Set up the sandbox (one time, for dynamic detonation)

Only needed if you want to *detonate* ELF files and watch their behaviour.

```bash
sandbox/create_vm.sh            # makes the dedicated VM with NO host folders mounted
podman machine start secbox-vm
sandbox/vm_setup.sh             # installs gVisor, hardens the kernel, runs the escape audit
.venv/bin/python -c "from secbox.dynamic.runner import Sandbox; Sandbox().build_image('sandbox/runner')"
sandbox/sinkhole/start_sinkhole.sh   # optional: fake network to capture callbacks
```

> Note: only one Podman VM runs at a time. Starting `secbox-vm` stops your default
> one; switch back with `podman machine stop secbox-vm && podman machine start podman-machine-default`.

Verify containment any time:

```bash
sandbox/escape_audit.sh         # should report 9/9 escape attempts blocked
```

### Step 5 — Detonate an ELF file

```bash
.venv/bin/python -m secbox.cli scan /path/to/sample.elf --detonate
```

This runs the file inside the gVisor cage, captures its system calls, scores both
the static features *and* the observed behaviour, and fuses them into one verdict.
`--timeout 40` controls how long it's allowed to run (seconds).

### Step 6 — Run the tests (recommended first thing)

```bash
.venv/bin/python -m pytest -q      # ~70 unit tests, no VM required
```

### Step 7 (advanced) — Retrain the models yourself

You don't need this to *use* SecBox — the trained models ship in `models/`. But to
reproduce the numbers in EVALUATION.md from scratch:

```bash
# PE model (needs the EMBOD dataset via kagglehub; set your Kaggle key first)
.venv/bin/python scripts/train_pe.py

# ELF dataset + model
.venv/bin/python scripts/build_elf_dataset.py
.venv/bin/python scripts/train_elf.py

# dynamic behaviour models
.venv/bin/python scripts/collect_traces.py      # needs the sandbox running
.venv/bin/python scripts/train_dynamic.py
.venv/bin/python scripts/train_bilstm.py

# the adversarial-robustness study and benchmarks
.venv/bin/python scripts/adversarial_pe.py
.venv/bin/python scripts/benchmark.py
```

Each writes its metrics JSON into `models/`; `EVALUATION.md` is written from those
numbers.

### What you get back (the verdict shape)

```json
{
  "file": { "name": "sample.elf", "sha256": "…", "format": "ELF" },
  "static": { "score": 0.97, "top_features": [ … ] },
  "dynamic": { "score": 0.88, "behaviours": ["mass_file_rewrite", "beacon"] },
  "yara":    [ { "rule": "SecBox_Ransomware_Behaviour", "severity": "high" } ],
  "verdict": { "label": "malicious", "score": 0.95, "reasons": [ … ] }
}
```

The **reasons** list is the point: every verdict explains itself.

---

## One-paragraph summary

> SecBox is a hybrid (static + dynamic) malware-analysis framework engineered for
> efficiency. Files are reduced to fixed-length feature vectors (EMBER-compatible
> 2,381-dim for PE; a custom 1,836-dim set with architecture-neutral opcodes for
> ELF) and classified with **gradient-boosted trees (LightGBM)** — chosen over deep
> nets for speed, small footprint, and explainability — with RandomForest as a
> baseline. ELF samples are optionally detonated inside a **gVisor** user-space
> kernel running in a dedicated, host-isolated VM, giving VM-grade safety at
> container speed and invisible syscall telemetry; a **BiLSTM** plus a readable
> behaviour grammar interpret that telemetry. Signals are combined in an
> explainable fusion layer. Evaluation uses **group-aware and leave-one-family-out
> splits** and **detection-at-fixed-FPR**, and includes an **adversarial-robustness**
> study with adversarial training — with weaknesses (e.g. poor cross-family recon
> detection) disclosed rather than hidden.
