import { useRef, useState } from "react";

export function DropZone(props: { onFile: (f: File) => void; busy: boolean; maxMb?: number; compact?: boolean }) {
  const input = useRef<HTMLInputElement>(null);
  const [over, setOver] = useState(false);

  function pick(files: FileList | null) {
    const f = files?.[0];
    if (f && !props.busy) props.onFile(f);
  }

  return (
    <div
      className={`drop ${props.compact ? "drop-compact" : ""} ${over ? "drop-over" : ""} ${props.busy ? "drop-busy" : ""}`}
      role="button"
      tabIndex={0}
      aria-label="Choose a file to analyse"
      aria-disabled={props.busy}
      onClick={() => !props.busy && input.current?.click()}
      onKeyDown={(e) => {
        if ((e.key === "Enter" || e.key === " ") && !props.busy) {
          e.preventDefault();
          input.current?.click();
        }
      }}
      onDragOver={(e) => {
        e.preventDefault();
        setOver(true);
      }}
      onDragLeave={() => setOver(false)}
      onDrop={(e) => {
        e.preventDefault();
        setOver(false);
        pick(e.dataTransfer.files);
      }}
    >
      <input
        ref={input}
        type="file"
        hidden
        onChange={(e) => {
          pick(e.target.files);
          e.target.value = "";
        }}
      />
      {props.busy ? (
        <div className="drop-text">
          <span className="spinner" aria-hidden="true" />
          <strong>Analysing…</strong>
          <span className="muted">in memory, not executed</span>
        </div>
      ) : props.compact ? (
        <div className="drop-text">
          <strong>Analyse another file</strong>
          <span className="muted">drop it here or click</span>
        </div>
      ) : (
        <div className="drop-text">
          <svg className="drop-icon" viewBox="0 0 24 24" aria-hidden="true">
            <path d="M12 3v12m0-12-4 4m4-4 4 4M4 15v4a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-4" />
          </svg>
          <strong>Drop a PE or ELF file here, or click to choose</strong>
          <span className="muted">
            Windows .exe / .dll or Linux binaries · up to {props.maxMb ?? 64} MB
          </span>
          <span className="muted small">
            The file is analysed in memory on this computer. It is never executed, uploaded elsewhere or saved.
          </span>
        </div>
      )}
    </div>
  );
}
