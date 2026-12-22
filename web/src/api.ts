import type { Health, Report } from "./types";

async function errorText(res: Response): Promise<string> {
  try {
    const body = await res.json();
    if (typeof body?.detail === "string") return body.detail;
  } catch {
    /* not JSON */
  }
  return `The server answered ${res.status} ${res.statusText}.`;
}

export async function getHealth(): Promise<Health> {
  const res = await fetch("/api/health");
  if (!res.ok) throw new Error(await errorText(res));
  return res.json();
}

export async function analyzeFile(file: File, signal?: AbortSignal): Promise<Report> {
  const form = new FormData();
  form.append("file", file, file.name);
  const res = await fetch("/api/analyze", { method: "POST", body: form, signal });
  if (!res.ok) throw new Error(await errorText(res));
  return res.json();
}
