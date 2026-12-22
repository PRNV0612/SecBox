import type { Report } from "../types";
import { formatBytes, formatNumber } from "../format";
import { Card, Chip, CopyButton } from "./ui";

const TYPE_TEXT = { pe: "Windows PE", elf: "Linux ELF", unknown: "Unknown format" } as const;

export function IdentityCard({ report }: { report: Report }) {
  const f = report.file;
  const arch = report.pe?.machine ?? report.elf?.machine;
  const hashes: [string, string | null][] = [
    ["SHA-256", f.hash.sha256],
    ["SHA-1", f.hash.sha1],
    ["MD5", f.hash.md5],
    ["TLSH", f.hash.tlsh],
  ];
  return (
    <Card title="File">
      <div className="ident-name" title={f.name}>
        {f.name}
      </div>
      <div className="ident-chips">
        <Chip tone="info">{TYPE_TEXT[f.type]}</Chip>
        {arch && <Chip>{arch}</Chip>}
        <Chip title={`${formatNumber(f.size)} bytes`}>{formatBytes(f.size)}</Chip>
        <Chip>entropy {f.entropy.toFixed(2)}</Chip>
      </div>
      <table className="hashes">
        <tbody>
          {hashes.map(([k, v]) => (
            <tr key={k}>
              <th scope="row">{k}</th>
              <td className="mono">{v ?? "n/a (file too small or uniform)"}</td>
              <td>{v && <CopyButton value={v} label={k} />}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </Card>
  );
}
