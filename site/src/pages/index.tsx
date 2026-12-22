import type {ReactNode} from 'react';
import Link from '@docusaurus/Link';
import useBaseUrl from '@docusaurus/useBaseUrl';
import Layout from '@theme/Layout';
import CodeBlock from '@theme/CodeBlock';
import styles from './index.module.css';

const FEATURES: {title: string; body: string; icon: ReactNode}[] = [
  {
    title: 'Static triage in milliseconds',
    body: 'Drop in a Windows PE or Linux ELF file and get hashes, structure, imports, strings, IOCs, YARA matches and an entropy map without ever running it.',
    icon: <path d="M4 4h16v16H4zM4 9h16M9 9v11" />,
  },
  {
    title: 'ML verdicts that explain themselves',
    body: 'Gradient-boosted models score each file, and every verdict lists the rules and findings behind it, plus warnings when the score deserves less trust.',
    icon: <path d="M4 19V9m6 10V5m6 14v-7m4 7H2" />,
  },
  {
    title: 'A sandbox your host stays out of',
    body: 'Linux samples run inside gVisor, in a locked-down container, in a dedicated VM that shares no folders with your computer. An 11-check escape audit proves it.',
    icon: <path d="M12 2 4 5v6c0 5 3.4 9.4 8 11 4.6-1.6 8-6 8-11V5l-8-3Z" />,
  },
  {
    title: 'Behaviour you can read',
    body: 'Syscalls are captured invisibly to the sample and turned into named behaviours (ransomware-style file rewriting, beacons, persistence, mining) with MITRE ATT&CK IDs.',
    icon: <path d="M3 12h4l3-8 4 16 3-8h4" />,
  },
  {
    title: 'Built for current threats',
    body: 'Rules and checks for fileless memfd execution, io_uring monitor bypass, LD_PRELOAD rootkits, cryptominers, IoT botnets and sandbox-evading malware.',
    icon: <path d="M12 8v5m0 3h.01M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0Z" />,
  },
  {
    title: 'Local and private',
    body: 'Everything runs on your machine. Files are analysed in memory and never uploaded or stored. No account, no cloud, no telemetry.',
    icon: <path d="M7 11V7a5 5 0 0 1 10 0v4M5 11h14v10H5z" />,
  },
];

const WALLS = [
  ['Dedicated VM', 'A separate Linux kernel with no shared folders. Setup refuses to continue if it can see your files.'],
  ['gVisor', 'A kernel written in software intercepts every syscall, so the sample never touches a real kernel.'],
  ['Locked container', 'Read-only, no capabilities, no privilege escalation, non-root, memory and process limits, hard timeout.'],
  ['No real network', 'No network by default, or an internal sinkhole that records call-homes and has no route out.'],
];

function Icon({children}: {children: ReactNode}) {
  return (
    <svg className={styles.icon} viewBox="0 0 24 24" aria-hidden="true">
      {children}
    </svg>
  );
}

export default function Home(): ReactNode {
  const demoShot = useBaseUrl('/img/demo-report.png');
  return (
    <Layout
      title="Open-source malware analysis"
      description="SecBox: fast static triage of Windows and Linux binaries, ML verdicts that explain themselves, and a hardened gVisor sandbox. Runs entirely on your machine.">
      <header className={styles.hero}>
        <div className={styles.heroInner}>
          <p className={styles.kicker}>Open-source malware analysis</p>
          <h1 className={styles.title}>
            Look inside suspicious files.
            <br />
            <span className={styles.accent}>Watch what they do, safely.</span>
          </h1>
          <p className={styles.lead}>
            SecBox combines fast static analysis of Windows and Linux binaries, machine-learning verdicts that explain
            themselves, and a hardened gVisor sandbox for watching Linux malware run, all on your own machine.
          </p>
          <div className={styles.ctas}>
            <Link className="button button--primary button--lg" to="/demo">
              Try the live demo
            </Link>
            <Link className="button button--secondary button--lg" to="/docs/getting-started/get-the-code">
              Get started
            </Link>
          </div>
          <p className={styles.small}>Free and open source · macOS, Linux and Windows · no account needed</p>
        </div>
        <div className={styles.shotWrap}>
          <Link to="/demo" aria-label="Open the live demo">
            <img
              className={styles.shot}
              src={demoShot}
              alt="A SecBox static analysis report showing a verdict, score bar, file hashes and key findings"
              width={1400}
              height={875}
            />
          </Link>
        </div>
      </header>

      <main>
        <section className={styles.section}>
          <h2 className={styles.h2}>What SecBox does</h2>
          <div className={styles.grid}>
            {FEATURES.map((f) => (
              <div key={f.title} className={styles.card}>
                <Icon>{f.icon}</Icon>
                <h3>{f.title}</h3>
                <p>{f.body}</p>
              </div>
            ))}
          </div>
        </section>

        <section className={`${styles.section} ${styles.band}`}>
          <h2 className={styles.h2}>How it works</h2>
          <p className={styles.sectionLead}>Two kinds of analysis, one explainable verdict.</p>
          <div className={styles.flow}>
            <div className={styles.flowCol}>
              <div className={styles.flowHead}>Static · any file</div>
              <ol>
                <li>Parse the PE or ELF structure</li>
                <li>Extract 2,381 (PE) or 1,836 (ELF) features</li>
                <li>Scan with 5,000+ YARA rules</li>
                <li>Score with the static ML model</li>
              </ol>
            </div>
            <div className={styles.flowCol}>
              <div className={styles.flowHead}>Dynamic · Linux ELF</div>
              <ol>
                <li>Stream the sample into the sandbox VM</li>
                <li>Run it inside gVisor among decoy files</li>
                <li>Turn the syscall trace into behaviours</li>
                <li>Score with the behaviour ML model</li>
              </ol>
            </div>
            <div className={`${styles.flowCol} ${styles.flowOut}`}>
              <div className={styles.flowHead}>Verdict</div>
              <ol>
                <li>Malicious / benign with a 0–1 score</li>
                <li>The rules and behaviours that drove it</li>
                <li>Warnings when to trust it less</li>
                <li>Full JSON report</li>
              </ol>
            </div>
          </div>
          <p className={styles.center}>
            <Link to="/docs/concepts/how-it-works">Read how it works →</Link>
          </p>
        </section>

        <section className={styles.section}>
          <h2 className={styles.h2}>Your computer stays out of reach</h2>
          <p className={styles.sectionLead}>
            Malware runs behind four walls, and SecBox tests them every time you set it up.
          </p>
          <div className={styles.walls}>
            {WALLS.map(([t, b], i) => (
              <div key={t} className={styles.wall}>
                <div className={styles.wallNum}>{i + 1}</div>
                <div>
                  <h3>{t}</h3>
                  <p>{b}</p>
                </div>
              </div>
            ))}
          </div>
          <p className={styles.center}>
            <Link to="/docs/sandbox/overview">Sandbox safety model →</Link>
          </p>
        </section>

        <section className={`${styles.section} ${styles.band}`}>
          <h2 className={styles.h2}>Up and running in a few minutes</h2>
          <p className={styles.sectionLead}>Static analysis needs only Python and Node.js. The sandbox is optional.</p>
          <div className={styles.quick}>
            <CodeBlock language="bash">
              {`git clone https://github.com/PRNV0612/SecBox.git
cd SecBox
python3.12 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python scripts/download_models.py     # ready-trained models, checksum-verified
(cd web && npm install && npm run build)
.venv/bin/python -m secbox.web                   # open http://localhost:8765`}
            </CodeBlock>
          </div>
          <div className={styles.ctas}>
            <Link className="button button--primary button--lg" to="/docs/getting-started/get-the-code">
              Full setup guide
            </Link>
            <Link className="button button--secondary button--lg" to="/docs/sandbox/overview">
              Set up the sandbox
            </Link>
          </div>
        </section>
      </main>
    </Layout>
  );
}
