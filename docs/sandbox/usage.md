# Detonate a file

Use `.venv/bin/python` on macOS and `.venv/Scripts/python` on Windows; the examples
below use `python` for short.

## Detonate a file from the command line

```bash
python -m secbox.cli scan path/to/sample.elf --detonate
```

What happens:

1. Static analysis runs first (hashes, features, YARA, static ML score).
2. The file is **streamed into the VM's disk** over SSH. Nothing is shared.
3. It runs inside gVisor for up to `--timeout` seconds (default 40) with **no
   network**, as the unprivileged `deploy` user, among decoy documents.
4. gVisor's syscall log is turned into behaviours and a dynamic ML score.
5. Static and dynamic scores are fused into one verdict.

Useful options:

```bash
python -m secbox.cli scan sample.elf --detonate --timeout 90   # let slow samples act
python -m secbox.cli scan sample.elf --detonate --out report.json
```

The one-line summary is printed to stderr, the full JSON to stdout (or `--out`).

## Reading the result

The report has the same static sections as the web UI, plus a `dynamic` section.
The key parts:

```json
"verdict": {
  "label": "malicious",
  "score": 0.97,
  "components": { "static_ml": 0.41, "dynamic_ml": 0.97, "rule_floor": 0.85 },
  "reasons": ["behaviour:mass_file_transformation(high)"]
},
"dynamic": {
  "behaviours": [
    { "behaviour": "mass_file_transformation", "severity": "high",
      "attack": "T1486", "evidence": "103 files rewritten, 101 removed …" }
  ]
}
```

- **`score`** is the higher of the static and dynamic ML scores, raised to a floor
  when a high-severity rule or behaviour fires.
- **`reasons`** explains every rule that pushed the score up.
- **`behaviours`** are the readable patterns found in the syscall trace, each with
  a MITRE ATT&CK technique ID and the evidence.

Behaviours SecBox recognises:

| Behaviour | Severity | ATT&CK | Meaning |
|---|---|---|---|
| `mass_file_transformation` | high | T1486 | Many files read, rewritten and removed: ransomware pattern |
| `mass_file_renaming` | high | T1486 | Many files renamed (e.g. to `.locked`) |
| `mass_file_deletion` | high | T1485 | Bulk deletion / wiping |
| `credential_file_access` | high | T1552 | Read `/etc/shadow`, SSH keys, cloud credentials… |
| `persistence_mechanism` | high | T1053/T1543/T1098 | Wrote cron, systemd, rc files or `authorized_keys` |
| `download_and_execute` | high | T1105 | Fetched something, made it executable, ran it |
| `fileless_execution` | high | T1620 | Ran code from memory (`memfd_create` + exec) |
| `periodic_network_beacon` | high | T1071 | Regular repeated contact: command-and-control beacon |
| `mining_pool_contact` | high | T1496 | Talked to a cryptomining pool |
| `environment_profiling` | medium | T1497 | Probed for VMs, containers or debuggers |
| `excessive_dns_lookups` | medium | T1568.002 | Many lookups: domain-generation algorithm pattern |
| `cpu_intensive_low_io` | medium | T1496 | Long CPU burn with little I/O: mining pattern |
| `io_uring_activity` | medium | T1562.001 | Used `io_uring`, a syscall-monitor bypass |
| `network_contact` | low | T1071 | Made a network connection |
| `heavy_process_spawning` | low | T1059 | Spawned many processes |
| `repeated_shell_execution` | low | T1059.004 | Ran a shell repeatedly |
| `ptrace_use` | low | T1622 | Used `ptrace` (anti-debugging or injection) |
| `benign_activity` | none | — | Nothing suspicious matched |

> The dynamic model was trained on benign tools driven into these behaviour
> patterns, not on live malware, so it detects **behaviour patterns**. Treat the
> behaviours list as the main evidence and the dynamic score as a summary of it.

## Detonate with the sinkhole (fake network)

The CLI always runs with no network. To see what a sample *tries* to contact, use
the Python API with `network="sinkhole"` (start the sinkhole first: [setup step 7](setup-macos.md#step-7--optional-start-the-network-sinkhole)):

```python
from secbox.dynamic.runner import Sandbox

sb = Sandbox()
res = sb.run_sample("path/to/sample.elf", timeout_s=60, network="sinkhole")
print(res.exit_code, res.timed_out, res.wall_s)
for b in res.behaviours:
    print(b["severity"], b["behaviour"], "-", b["evidence"])
```

Every DNS name the sample looks up resolves to the sinkhole, which logs the
lookup and accepts TCP connections so the sample shows its next step.

## Catch sandbox-evading malware (differential re-run)

Some malware checks whether it's in a sandbox and stays quiet if so. gVisor can be
detected (its kernel reports `4.19.0-gvisor`). The differential mode runs the same
behaviour **twice**, once under gVisor and once under plain `crun` (which looks like
an ordinary Linux host), and compares what actually happened to the decoy files
and the network.

`Differential().run()` takes a **shell script**, which runs with `bash -c` inside
the runner image with the decoy documents at `/home/deploy/Documents`:

```python
from secbox.dynamic.differential import Differential

script = "cd ~/Documents && ls -la && uname -r"      # whatever behaviour you want to compare
result = Differential().run(script, network="none")
print(result["verdict"])          # "sandbox-evasion: ..." or "no differential behaviour"
print(result["outcome_gap"])      # how much more it did under crun (0 = same)
print(result["gvisor"], result["crun"])   # files created/deleted/modified, sinkhole contacts
```

> Today the differential mode runs scripts (this is how the evaluation's evasive
> scenario was tested). It doesn't yet take a sample file directly; to compare a
> real sample you would need to add it to the runner image first.

> The `crun` run has **one less wall**: no gVisor, so the sample talks to the VM's
> kernel directly. It is still inside the VM, which shares nothing with your
> computer. Only use differential mode after the escape audit passes.

## Python API reference

| Call | What it does |
|---|---|
| `Sandbox(vm="secbox-vm", memory="512m", nproc=96, pids=256)` | Connects to the VM, fails if it isn't running |
| `Sandbox().run_sample(path, argv=None, timeout_s=40, network="none")` | Detonates a file. `network` is `"none"` or `"sinkhole"` |
| `Sandbox().run_command(cmd_list, timeout_s=40, network="none")` | Runs a command that is already in the runner image |
| `Sandbox().build_image("sandbox/runner")` | (Re)builds the runner image inside the VM |
| `Differential().run(script, network="none")` | gVisor-vs-crun evasion comparison |

Each run returns a `RunResult` with `exit_code`, `timed_out`, `wall_s`, `report`
(full dynamic report), `behaviours`, `vector` (ML features), `syscall_seq` and
`stdout`.
