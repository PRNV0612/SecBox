# Design choices

Why SecBox uses each model and tool, and what the alternatives would have cost.
The ideas themselves are explained in [How it works](how-it-works.md).

## Why LightGBM for the static classifier (vs. a deep neural net / SVM)

| Option | Why not (here) |
|---|---|
| **Deep neural network** | Needs huge data + GPU, slow to train, and — crucially — it's a black box. For 2,381 hand-built tabular features, it doesn't beat trees and is far harder to explain or ship "lightweight." |
| **SVM** | Doesn't scale to ~1M samples; kernel methods get painfully slow and memory-hungry at that size. |
| **Plain logistic regression** | Too simple — can't capture the non-linear interactions between features. |
| ✅ **LightGBM (gradient-boosted trees)** | *The* standard for tabular data. Fast to train (minutes, CPU-only), tiny model file, naturally handles mixed feature scales, gives **feature-importance** (explainability), and is what "lightweight" demands. It's also what the original EMBER paper used, so results are comparable. |

This directly serves SecBox's goal of being efficient and lightweight. A GPU-hungry
transformer would work against it.

## Why also RandomForest? (and why it's the ELF model)

RandomForest started as a **baseline/sanity check**. If a simpler, older model is
close to LightGBM, you've shown the problem isn't trivial *and* you have a fallback
that needs no special library.

- **For Windows PE**, LightGBM clearly wins (98.6% vs 92% accuracy), so it's the PE
  model.
- **For Linux ELF**, RandomForest won. The ELF training data has only five malware
  families. When each family was hidden in turn, RandomForest still caught 87% of
  malware at a 1% false-positive rate, with no false alarms at all; LightGBM caught
  61%. Boosted trees chase the details of the families they were shown, while a
  forest of independent trees, each seeing different features, generalises more
  gracefully when data is narrow. So RandomForest is the ELF model.

Choosing per file type from the evaluation, rather than using one model everywhere,
is a small change in `secbox/ml/predict.py` with a big effect on ELF verdicts.

## Why BiLSTM for the behaviour model (vs. a Transformer)

System calls are a **sequence** — order matters ("open then encrypt then delete" ≠
"delete then open"). Sequence models:

| Option | Why not (here) |
|---|---|
| **Transformer** | Data-hungry and overkill for our dataset size; would overfit and isn't "lightweight." |
| **Plain RNN** | Forgets long-range context (the vanishing-gradient problem). |
| ✅ **BiLSTM** | Reads the syscall sequence **both directions**, remembers long-range patterns, trains fine on a modest dataset and a CPU. Right-sized for the job. |

We run it *alongside* a gradient-boosted model on summary features, so we get both
"the shape of the whole run" (trees) and "the order of events" (BiLSTM).

## Why gVisor (vs. plain Docker / vs. a full VM)

| Option | Trade-off |
|---|---|
| **Plain Docker/container** | Shares the real kernel — one kernel exploit and the malware is on the host. Too risky for detonating malware. |
| **Full VM per sample** (classic sandbox) | Very strong isolation, but heavy: GBs of RAM, seconds-to-minutes to boot. Fights the "lightweight" goal. |
| ✅ **gVisor (runsc)** | A **software kernel** between malware and the host → container-level speed with much VM-level safety. Starts in ~0.1s, ~10MB. And it gives us free, invisible syscall logging. We still wrap it in a throwaway VM with no host mounts for a second wall. |

This is the single most important design choice for hitting *both* "safe" and
"lightweight" at once.

## Why TLSH (vs. MD5/SHA fingerprints)

MD5 identifies a file *exactly* — change one byte and it's a stranger. Attackers
flip bytes on purpose. **TLSH** produces *similar* hashes for *similar* files, so it
recognizes the thousandth variant of a known malware family. It complements ML: ML
generalizes to unseen patterns; TLSH nails near-duplicates cheaply.

## Why containers at all / why Podman (vs. Docker Desktop)

Containers give us a reproducible, disposable, resource-capped execution unit — the
natural "cage." On macOS we use **Podman** because it's **rootless and daemonless**
(no always-running privileged background service — a smaller attack surface), it's
open-source, and it drops cleanly into a dedicated VM we fully control.

## Why EMBER features (vs. inventing our own PE features)

EMBER is a **published, peer-reviewed standard**. Reusing it means (a) our numbers
are credible, (b) our results are directly comparable to prior work, and (c) we don't
reinvent years of domain knowledge. We *did* reimplement it on a modern parsing
library (LIEF) because the original is years old — that modernization is part of the
goal of handling new attack vectors.
