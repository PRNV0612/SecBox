# How it works

A plain-English tour of the ideas inside SecBox, for readers who aren't security
or machine-learning specialists. For *why* each tool was picked over the
alternatives, see [Design choices](design-choices.md).

## The core problem

We want to answer one question about a file: **"is this malware?"** — and do it
*cheaply and fast*. The classic way (spin up a full Windows virtual machine, let
the malware run for 5 minutes, watch what it does) is accurate but heavy: gigabytes
of RAM, minutes per sample. SecBox aims to get most of that signal for a tiny
fraction of the cost.

We attack the problem from two angles at once. This is called **hybrid analysis**:

- **Static analysis** — study the file *without running it*. Like judging a parcel
  by its shape, weight, and X-ray without opening it. Fast, safe, but a clever
  attacker can disguise the outside.
- **Dynamic analysis** — actually *run* the file in a safe cage and watch its
  behaviour. Like opening the parcel inside a bomb-disposal chamber. Slower, and
  you need the cage to be truly escape-proof, but behaviour is hard to fake.

Using both covers each one's blind spot. That's the whole architecture.

## Feature engineering — turning a file into numbers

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

## Three cheap "non-ML" signals we also compute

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

## The sandbox — how we run malware without getting infected

The sandbox has one non-negotiable rule: **the sample must never reach your
real computer**, not its kernel and not its files. SecBox gets there with layered
defences ("defence in depth": never rely on a single wall).

Think of it as nested boxes:

```
  Your computer
   └── a dedicated lightweight Linux VM  (secbox-vm)  ← wall 1: a separate kernel
        └── gVisor "fake kernel" (runsc)              ← wall 2: a software kernel
             └── a locked-down container               ← wall 3: the cage itself
                  └── the malware sample
```

- **Wall 1 — the VM.** The sandbox runs inside its own small Linux VM, and we build
  that VM with **no folders from your computer mounted into it**. Even if malware breaks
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

- **The proof.** `escape_audit.sh` actually *tries* 9 escape tricks under this
  exact profile, and checks 2 more things about the VM itself (no shared folders,
  no way to start programs on the host). It fails if any check fails. All 11 pass.
  We don't just claim it's safe; we test it.

**Key idea:** security is layered and *verified*, not assumed. Each wall is useless
alone; together they're very strong.

## Reading behaviour — the "behaviour grammar"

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
> set). So it detects **behaviour patterns**. This is stated plainly in the
> [results](../results.md): a limitation we disclose rather than hide.

## The ML pipeline — and the traps we avoided

Training a classifier sounds simple ("show it good and bad examples"), but the
*evaluation* is where many malware results quietly overstate themselves. We were careful:

- **Train/test split** — you train on one set of files and test on a *different*
  set, so you measure genuine generalization, not memorization.
- **Data leakage / group-aware splits** — malware comes in families (lots of
  near-identical variants). If a variant of family X is in training *and* its sibling
  is in the test set, the model looks brilliant but has really just memorized the
  family. We split **by family/group** so the test set contains families the model
  never saw. This is less flattering and more honest.
- **Leave-One-Family-Out (LOFO)** — we go further: hide an entire malware family at
  training time, then test on it. This simulates a *brand-new* threat. Our recon
  detector scored poorly here (AUC 0.31), and the static ELF model misses two of
  its five families when they're held out. We **report both** as real weaknesses
  rather than burying them.
- **Detection at a fixed false-positive rate** — "99% accuracy" is meaningless if
  1% of *clean* files get flagged (a company with 100,000 files would see 1,000 false
  alarms daily). So we report **"detection rate at 1% false positives"** — the metric
  defenders actually care about. Our PE model catches 98.1% of malware while
  wrongly flagging only 1% of clean files.

## The fusion layer — combining the signals

Finally, a **fusion** step (`secbox/verdict.py`) combines everything into one answer:
the static ML score, the dynamic ML score (if detonated), and a **rule floor** —
if YARA or the behaviour grammar fires something severe, the verdict can't be talked
down below a certain level no matter what the ML says. The output is a JSON verdict
with a label, a score, and **human-readable reasons**. Explainability was a design
goal: an analyst should see *why*, not just a number.

## Adversarial robustness — attackers fight back

Modern attackers don't just write malware; they *tweak* it specifically to fool ML
detectors (append junk, add fake imports, pad sections). We built this into the
evaluation:

- We wrote **attacks** that modify a malicious file to lower its score (e.g.
  `append_overlay`, `add_imports`, `pad_combo`).
- We measured how often each attack *evaded* the model (up to ~7.8%).
- We then did **adversarial training** — folding those tricked examples back into
  training so the model learns to resist them. Evasion dropped to ≤0.7%, at the cost
  of only ~1.8 points of clean accuracy. A documented, measured trade-off.
