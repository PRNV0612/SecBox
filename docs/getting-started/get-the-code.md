# Get the code from GitHub

SecBox lives at **[github.com/PRNV0612/SecBox](https://github.com/PRNV0612/SecBox)**.
This page shows every way to get it onto your computer and keep it up to date. If
you're new to Git, use **Option A**.

## What you'll download

The repository holds the source code, rules and documentation. It's small (a few MB).
Large or sensitive files are kept out on purpose and you get them separately:

| Not in the repository | Why | How you get it |
|---|---|---|
| Trained models | Too large for Git | One command downloads them from a GitHub Release ([Models](models.md)) |
| The YARA-Forge rule pack | Third-party, updated often | Downloaded during [Install](install.md) |
| Training datasets | Very large; include live malware | Only needed to retrain ([Models](models.md#train-them-yourself)) |
| The built web UI | Generated from source | Built during [Install](install.md) |

## Option A — Clone with HTTPS (simplest)

```bash
git clone https://github.com/PRNV0612/SecBox.git
cd SecBox
```

This creates a `SecBox` folder in the folder you ran it from. No GitHub account is
needed to download.

## Option B — Clone with SSH

If you have [SSH keys set up with GitHub](https://docs.github.com/en/authentication/connecting-to-github-with-ssh):

```bash
git clone git@github.com:PRNV0612/SecBox.git
cd SecBox
```

## Option C — GitHub CLI

```bash
gh repo clone PRNV0612/SecBox
cd SecBox
```

## Option D — Download a ZIP (no Git)

On the repository page, click **Code → Download ZIP**, then unzip it. This works,
but you can't update with `git pull` later. You'd have to download a new ZIP.

## Windows: keep Unix line endings

The sandbox scripts are shell scripts that run inside a Linux VM, so they must keep
Unix (LF) line endings. The repository's `.gitattributes` file handles this
automatically. If your Git is set to rewrite line endings globally and you see
`$'\r': command not found` later, clone again with:

```bash
git -c core.autocrlf=false clone https://github.com/PRNV0612/SecBox.git
```

## Check you have it

```bash
cd SecBox
git log --oneline -3      # the latest commits
ls                        # README.md, secbox/, web/, sandbox/, docs/, scripts/ …
```

What's in the folder:

| Folder | Contents |
|---|---|
| `secbox/` | The Python package: static analysis, sandbox driver, ML, web server |
| `web/` | Source of the web UI (React + TypeScript) |
| `sandbox/` | Scripts that create and harden the sandbox VM, the runner image, the sinkhole |
| `rules/` | SecBox's YARA rules (the YARA-Forge pack is added at install) |
| `scripts/` | Model download, training, evaluation and benchmark scripts |
| `models/` | Metrics files; the models themselves are downloaded here |
| `docs/` | This documentation |
| `site/` | The website you may be reading this on |
| `tests/` | Automated tests |

## Keep it up to date

From inside the `SecBox` folder:

```bash
git pull
```

Then re-run the parts of [Install](install.md) that changed: usually
`pip install -r requirements.txt` and `npm run build` in `web/`. Model releases
are versioned separately. `python scripts/download_models.py --check` tells you if
your models are current.

To use a specific released version instead of the latest code:

```bash
git fetch --tags
git tag                    # list versions
git checkout <tag-name>
```

## Fork it (to make your own changes)

If you want to change SecBox and maybe send the change back, **fork** it: click
**Fork** on the repository page, then clone *your* copy:

```bash
git clone https://github.com/<your-username>/SecBox.git
cd SecBox
git remote add upstream https://github.com/PRNV0612/SecBox.git
```

`upstream` lets you pull in new changes from the original later:

```bash
git fetch upstream
git merge upstream/main
```

[Contributing](../contributing.md) covers branches and pull requests.

**Next:** [Install SecBox](install.md).
