// Reports shown in the website's live demo. They are produced by the real
// SecBox pipeline: regenerate them with `python scripts/build_demo_reports.py`.
import type { Health, Report } from "../types";
import windowsPe from "./reports/windows-pe.json";
import linuxX64 from "./reports/linux-x64.json";
import linuxArm64 from "./reports/linux-arm64.json";
import minerConfig from "./reports/miner-config.json";

export interface DemoSample {
  id: string;
  title: string;
  kind: string;
  blurb: string;
  report: Report;
}

export const DEMO_SAMPLES: DemoSample[] = [
  {
    id: "windows-pe",
    title: "t64.exe",
    kind: "Windows PE",
    blurb: "Python's Windows console launcher. A clean result with a couple of imports worth noting.",
    report: windowsPe as unknown as Report,
  },
  {
    id: "miner-config",
    title: "miner-config-test.txt",
    kind: "Text file",
    blurb: "A harmless test file with cryptominer-style settings. A YARA rule forces a malicious verdict.",
    report: minerConfig as unknown as Report,
  },
  {
    id: "linux-x64",
    title: "md5sum",
    kind: "Linux · x86-64",
    blurb: "GNU coreutils. Shows the ELF structure view and the instruction mix.",
    report: linuxX64 as unknown as Report,
  },
  {
    id: "linux-arm64",
    title: "pinentry-curses",
    kind: "Linux · ARM64",
    blurb: "GnuPG's PIN prompt. Shows how SecBox warns when the model is outside what it was trained on.",
    report: linuxArm64 as unknown as Report,
  },
];

export const DEMO_HEALTH: Health = {
  version: "demo",
  models: { pe: true, elf: true },
  yara: { sources: { "yara-forge": 5088, secbox: 10 }, total: 5098 },
  max_upload_mb: 64,
  executes_files: false,
  stores_files: false,
};

/** The website's root: the demo is served from <site>/demo-app/. */
const SITE = import.meta.env.BASE_URL.replace(/demo-app\/$/, "");
export const DOCS_GET_STARTED = `${SITE}docs/getting-started/get-the-code`;
export const DOCS_WEB_UI = `${SITE}docs/static-analysis/web-ui`;
