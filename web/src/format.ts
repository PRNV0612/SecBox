// Small formatting helpers. None of these produce HTML: callers render the
// returned strings as React text nodes, which React escapes.

export function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  const units = ["KB", "MB", "GB"];
  let v = n / 1024;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v.toFixed(v < 10 ? 1 : 0)} ${units[i]}`;
}

export function formatNumber(n: number): string {
  return new Intl.NumberFormat("en").format(n);
}

/** Make a network indicator unclickable and safe to paste ("hxxps[://]evil[.]com"). */
export function defang(value: string): string {
  return value
    .replace(/^http/i, (m) => (m[0] === "H" ? "HXXP" : "hxxp"))
    .replace("://", "[://]")
    .replace(/\./g, "[.]");
}

/** IOC kinds that name network locations and are therefore defanged. */
export const NETWORK_IOCS = new Set(["urls", "ipv4", "onion", "stratum"]);

export const IOC_LABELS: Record<string, string> = {
  urls: "URLs",
  ipv4: "IPv4 addresses",
  onion: "Tor .onion addresses",
  win_paths: "Windows paths",
  registry: "Registry keys",
  base64_blob: "Base64 blobs",
  btc_wallet: "Bitcoin wallets",
  xmr_wallet: "Monero wallets",
  stratum: "Mining pool URLs",
};

/** PE timestamps are seconds since 1970; malware often zeroes or fakes them. */
export function peTimestamp(ts: number | null | undefined): { text: string; odd: string | null } {
  if (!ts) return { text: "0 (not set)", odd: "Timestamp is zero, which usually means it was wiped." };
  const d = new Date(ts * 1000);
  const text = d.toISOString().replace("T", " ").replace(/\.\d+Z$/, " UTC");
  if (d.getTime() > Date.now() + 86400000) return { text, odd: "Timestamp is in the future (likely forged)." };
  if (d.getUTCFullYear() < 1995) return { text, odd: "Timestamp is before 1995 (likely forged)." };
  return { text, odd: null };
}

export function humanize(key: string): string {
  return key.replace(/_/g, " ");
}

export const ENTROPY_PACKED = 7.2;
