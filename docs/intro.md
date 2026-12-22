# What is SecBox?

SecBox is an open-source toolkit for finding out whether a file is malicious and
what it does. It runs entirely on your own computer.

It works in two ways:

- **Static analysis** looks inside a Windows (`.exe`, `.dll`) or Linux (ELF) program
  **without running it**: hashes, structure, imported functions, strings, YARA rule
  matches, an entropy map, and a machine-learning verdict that explains itself.
  It takes milliseconds and needs only Python.
- **The sandbox** (optional) **runs** a Linux program in a heavily isolated
  environment and records everything it does at the system-call level. It then
  turns that trace into named behaviours such as "rewrote 100 documents and
  deleted the originals" or "contacted a server every 5 seconds".

Both feed one verdict: malicious or benign, a score from 0 to 1, and the reasons.

```mermaid
flowchart LR
    F[Suspicious file] --> S[Static analysis<br/>features · YARA · ML]
    F -. Linux ELF, optional .-> D[Sandbox<br/>gVisor · syscall trace · behaviours]
    S --> V[Verdict<br/>label · score · reasons]
    D --> V
```

## Try it before installing

The [live demo](https://prnv0612.github.io/SecBox/demo) shows the real interface with
reports SecBox produced from sample files.

## Where to start

| I want to… | Read |
|---|---|
| Get SecBox running on my computer | [Get the code](getting-started/get-the-code.md), then [Install](getting-started/install.md) |
| Scan a file | [Your first scan](getting-started/first-scan.md) |
| Use the web interface | [Static analysis UI](static-analysis/web-ui.md) |
| Run malware safely and watch it | [Sandbox overview](sandbox/overview.md) |
| Understand how it works and why | [How it works](concepts/how-it-works.md) and [Design choices](concepts/design-choices.md) |
| See how accurate it is | [Results](results.md) |
| Contribute a fix or a rule | [Contributing](contributing.md) |

## What SecBox is not

- **Not an antivirus.** It doesn't watch your computer or block anything. You give
  it a file and it tells you about that file.
- **Not a cloud service.** Nothing is uploaded anywhere. This also means you install
  and run it yourself.
- **Not proof.** Verdicts are triage signals to help a person decide. The
  [results](results.md) page shows where SecBox is strong and where it isn't.
