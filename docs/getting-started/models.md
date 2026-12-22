# Models

SecBox's verdicts come from machine-learning models trained on labelled files. The
trained models aren't stored in the Git repository. They're published as files on
a [GitHub Release](https://github.com/PRNV0612/SecBox/releases/tag/models-v1.0.0).

## Download them

```bash
python scripts/download_models.py           # download what's missing
python scripts/download_models.py --check   # verify what's installed
python scripts/download_models.py --force   # download again
```

| File | Size | Used for |
|---|---|---|
| `pe_lightgbm.joblib` | 8.8 MB | Windows PE verdicts (LightGBM on EMBER features) |
| `elf_randomforest.joblib` | 5.3 MB | Linux ELF verdicts (RandomForest, x86-64) |
| `dynamic_lightgbm.joblib` | 0.3 MB | Sandbox behaviour verdicts |
| `pe_lightgbm_hardened.joblib` | 8.8 MB | The adversarially trained PE model from the robustness study |
| `dynamic_bilstm.pt` | 0.3 MB | The syscall-sequence model from the evaluation |

### Why the downloader checks checksums

Model files are Python *pickles*, and loading a pickle can run any code inside it.
A model file from an untrusted source is effectively a program. So
`download_models.py` holds the SHA-256 of every file. Those checksums come from the
repository you cloned, not from the download. A file that doesn't match is deleted
and never loaded.

**Only load model files you got this way, or trained yourself.**

## Without models

Everything except the ML score still works: hashes, structure, imports, strings,
YARA, entropy and sandbox behaviours. The web UI shows the missing models in yellow
in its header, and reports say there is no ML score.

## Which model is used for what

SecBox picks the model that performed best for each file type in the
[evaluation](../results.md):

| File type | Model | Why |
|---|---|---|
| Windows PE | LightGBM | Best on the large EMBER + BODMAS benchmark |
| Linux ELF | RandomForest | Generalises much better to malware families it never saw |
| Sandbox behaviour | LightGBM | Fast and accurate on behaviour features |

If the preferred model is missing, SecBox falls back to the other one if present
(see `secbox/ml/predict.py`).

## Train them yourself

You only need this to reproduce the results or retrain on your own data. Each
script writes its model and a metrics file into `models/`.

| Model | Data you need | Command |
|---|---|---|
| PE | The **EMBOD** dataset (EMBER 2018 + BODMAS, ~934K pre-extracted feature vectors) from Kaggle, via `kagglehub`. You need a Kaggle account and an [API key](https://www.kaggle.com/docs/api) | `python scripts/train_pe.py` |
| ELF | ELF features built by `scripts/build_elf_dataset.py` from Labeled-Elfs and container images | `python scripts/train_elf.py` |
| Dynamic | Sandbox traces from `scripts/collect_traces.py` (needs the [sandbox](../sandbox/overview.md)) | `python scripts/train_dynamic.py` and `python scripts/train_bilstm.py` |

> **About malware datasets.** The ELF dataset scripts download live malware
> samples, extract features from them **without running them**, and delete them.
> Your antivirus may react; do this on an analysis machine.

After retraining, `download_models.py --check` reports your files as different from
the release. That's expected: the checksums identify the published models.
