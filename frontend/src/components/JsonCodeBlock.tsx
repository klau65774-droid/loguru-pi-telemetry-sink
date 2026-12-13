import { useState, type ReactNode } from "react";
import { Check, Copy } from "lucide-react";

interface JsonCodeBlockProps {
  content: string;
  mode?: "upstream" | "guard" | "plain";
  copyLabel: string;
  copiedLabel: string;
  maxHeight?: number;
}

function formatJsonForDisplay(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) return "";
  try {
    const parsed = JSON.parse(trimmed);
    return JSON.stringify(parsed, null, 2);
  } catch {
    return raw;
  }
}

function highlightInlineTokens(text: string, mode: "upstream" | "guard" | "plain"): ReactNode[] {
  if (mode === "plain") return [text];

  const pattern =
    mode === "upstream"
      ? /(\\r\\n|\\n|\\u001b\[[0-9;]*[A-Za-z]|\\x1b\[[0-9;]*[A-Za-z]|\u001b\[[0-9;]*[A-Za-z]|NaN|Infinity|sk-proj-[A-Za-z0-9_-]+|AKIA[A-Z0-9]{12,})/g
      : /(\\\\r\\\\n|\\\\n|\[REDACTED:[A-Z0-9_]+\]|\[NON_FINITE:[^\]]+\])/g;

  const parts: ReactNode[] = [];
  let lastIndex = 0;
  let match: RegExpExecArray | null;
  let keyIdx = 0;

  while ((match = pattern.exec(text)) !== null) {
    if (match.index > lastIndex) {
      parts.push(text.slice(lastIndex, match.index));
    }
    const token = match[0];
    const displayToken = token.replace(/\u001b/g, "\\x1b");
    parts.push(
      <mark
        key={`hl-${keyIdx++}`}
        className={mode === "upstream" ? "code-mark-danger" : "code-mark-safe"}
      >
        {displayToken}
      </mark>
    );
    lastIndex = match.index + token.length;
  }
  if (lastIndex < text.length) {
    parts.push(text.slice(lastIndex));
  }
  return parts;
}

function renderJsonLine(line: string, mode: "upstream" | "guard" | "plain"): ReactNode {
  const kvMatch = line.match(/^(\s*)("[^"]+")(\s*:\s*)(.*)$/);
  if (kvMatch) {
    const [, indent, keyToken, colon, rest] = kvMatch;
    const trimmedRest = rest.trim();
    let valClass = "code-str";
    if (/^(true|false|null),?$/.test(trimmedRest)) {
      valClass = "code-bool";
    } else if (/^-?\d+(\.\d+)?,?$/.test(trimmedRest)) {
      valClass = "code-num";
    } else if (trimmedRest === "{" || trimmedRest === "[" || trimmedRest === "{}" || trimmedRest === "[]") {
      valClass = "code-punct";
    }
    return (
      <>
        {indent}
        <span className="code-key">{keyToken}</span>
        <span className="code-punct">{colon}</span>
        <span className={valClass}>{highlightInlineTokens(rest, mode)}</span>
      </>
    );
  }
  if (/^\s*[{}\[\],]+\s*$/.test(line)) {
    return <span className="code-punct">{line}</span>;
  }
  return <span className="code-str">{highlightInlineTokens(line, mode)}</span>;
}

export function JsonCodeBlock({
  content,
  mode = "plain",
  copyLabel,
  copiedLabel,
  maxHeight = 320,
}: JsonCodeBlockProps) {
  const [copied, setCopied] = useState(false);
  const formatted = formatJsonForDisplay(content);
  const lines = formatted ? formatted.split("\n") : [""];

  async function handleCopy() {
    try {
      await navigator.clipboard.writeText(formatted);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1600);
    } catch {
      // clipboard unavailable in restricted headless context
    }
  }

  return (
    <div className="code-frame">
      <button
        type="button"
        className="code-copy-btn"
        aria-label={copied ? copiedLabel : copyLabel}
        title={copied ? copiedLabel : copyLabel}
        onClick={() => void handleCopy()}
      >
        <span className="icon-slot" aria-hidden="true">
          {copied ? <Check size={13} /> : <Copy size={13} />}
        </span>
      </button>
      <div className="code-scroll" style={{ maxHeight }}>
        <pre className="code-pre">
          {lines.map((line, idx) => (
            <div key={`ln-${idx}`} className="code-line">
              <span className="code-ln" aria-hidden="true">
                {String(idx + 1).padStart(2, "0")}
              </span>
              <span className="code-content">{renderJsonLine(line, mode)}</span>
            </div>
          ))}
        </pre>
      </div>
    </div>
  );
}
