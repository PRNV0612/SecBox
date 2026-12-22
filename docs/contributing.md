# Contributing

Fixes, YARA rules, docs and new features are welcome. This page covers the GitHub
workflow from fork to pull request.

## 1. Fork and clone

Click **Fork** on [the repository](https://github.com/PRNV0612/SecBox), then:

```bash
git clone https://github.com/<your-username>/SecBox.git
cd SecBox
git remote add upstream https://github.com/PRNV0612/SecBox.git
```

Then [install](getting-started/install.md) as usual.

## 2. Make a branch

Keep each change on its own branch, starting from the latest `main`:

```bash
git fetch upstream
git switch -c fix-elf-parser upstream/main
```

## 3. Change, then check

```bash
python -m pytest -q              # all tests; no VM needed
cd web && npm run typecheck      # if you touched the UI
cd site && npm run build         # if you touched the docs or the site
```

If you changed anything in `sandbox/`, also run the [escape audit](sandbox/setup-macos.md#step-5--check-the-escape-audit)
on a real sandbox VM and paste its output into your pull request.

## 4. Commit and push

```bash
git add -A
git commit -m "Fix ELF parsing of binaries with no section headers"
git push -u origin fix-elf-parser
```

## 5. Open a pull request

GitHub shows a **Compare & pull request** button after the push. Describe what
changed and how you tested it. GitHub Actions builds the site for every pull
request to catch broken docs.

## Ground rules

- **Never commit malware**, not even zipped or encrypted. Tests use harmless
  fixtures (`tests/fixtures/`). If a test needs a malicious-looking file, write a
  text file that matches a rule, like `tests/fixtures/demo/miner-config-test.txt`.
- **Never commit secrets**: API keys, Kaggle tokens, `.env` files.
- **Don't weaken the sandbox** to make something work: no host mounts, no
  `--privileged`, no removing `--runtime=runsc`. If a sample needs more, say so in
  an issue first.
- **Keep the web UI safe for hostile input**: render sample-derived text as text
  (never `dangerouslySetInnerHTML`), and keep the Content-Security-Policy strict.

## Adding a YARA rule

Add it to `rules/secbox.yar` with `severity` (`low`, `medium`, `high`, `critical`),
`description` and, if possible, a MITRE ATT&CK ID in `attack`, like the existing
rules. `high` and `critical` rules set a [score floor](static-analysis/reports.md#verdict),
so reserve them for patterns that are rarely benign. Add a test in `tests/` that
matches a harmless fixture.

## Working on the docs and site

The docs are the Markdown files in `docs/`, which the website renders with
[Docusaurus](https://docusaurus.io/). To preview:

```bash
cd site
npm install
npm start          # http://localhost:3000/SecBox/, reloads as you edit
```

`npm start` and `npm run build` first build the [live demo](https://prnv0612.github.io/SecBox/demo)
from `web/` (`npm run build:demo`). The demo's reports are in
`web/src/demo/reports/` and are regenerated with
`python scripts/build_demo_reports.py`.

Pushing to `main` deploys the site to GitHub Pages through
`.github/workflows/deploy-site.yml`.

> `npm audit` reports advisories in Docusaurus's build tools (webpack dev server and
> friends). They affect only the local build and preview, not the published site,
> which is static HTML. They're fixed when Docusaurus updates its dependencies.
