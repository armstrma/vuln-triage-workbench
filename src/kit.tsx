// Local, dependency-free stand-ins for the canvas kit components the workbench uses.
import {
  useEffect,
  useMemo,
  useState,
  type ChangeEvent,
  type CSSProperties,
  type ReactNode,
} from "react";

export { useMemo, useState };
export type { ChangeEvent, CSSProperties };

type Tone = "success" | "warning" | "danger";

const theme = {
  bg: { subtle: "var(--bg-subtle)" },
  border: { default: "var(--border)" },
  text: { primary: "var(--text)", secondary: "var(--text-2)" },
  font: {
    mono: "var(--mono)",
    code: { fontSize: 13, lineHeight: 1.5 },
  },
  radius: { md: 8 },
};

export function useGrokTheme() {
  return theme;
}

export function Page({ title, summary, children }: { title: string; summary?: string; width?: string; children?: ReactNode }) {
  useEffect(() => {
    document.title = title;
  }, [title]);
  return (
    <div className="page">
      <header className="page-header">
        <h1>{title}</h1>
        {summary && <p className="page-summary">{summary}</p>}
      </header>
      <main>{children}</main>
      <footer className="page-footer">
        Runs entirely in your browser. Not affiliated with or endorsed by CISA, FIRST, or ISACA. Source on{" "}
        <a href="https://github.com/armstrma/vuln-triage-workbench" target="_blank" rel="noopener noreferrer">
          GitHub
        </a>
        .
      </footer>
    </div>
  );
}

export function Section({
  heading,
  id,
  caption,
  actions,
  children,
}: {
  heading?: string;
  id?: string;
  caption?: string;
  actions?: ReactNode;
  children?: ReactNode;
}) {
  return (
    <section className="section" id={id}>
      {(heading || actions) && (
        <div className="section-head">
          {heading && <h2>{heading}</h2>}
          {actions && <div className="section-actions">{actions}</div>}
        </div>
      )}
      {caption && <p className="caption">{caption}</p>}
      <div className="section-body">{children}</div>
    </section>
  );
}

export function Text({ children }: { children?: ReactNode }) {
  return <p className="text">{children}</p>;
}

export function Callout({ lead, tone = "info", children }: { lead?: string; tone?: "info" | Tone; children?: ReactNode }) {
  const body = typeof children === "string" ? linkify(children) : children;
  return (
    <div className={`callout tone-${tone}`} role="note">
      {lead && <div className="callout-lead">{lead}</div>}
      {body && <div className="callout-body">{body}</div>}
    </div>
  );
}

function linkify(text: string): ReactNode {
  const parts = text.split(/(https?:\/\/[^\s]+)/g);
  if (parts.length === 1) return text;
  return parts.map((p, i) =>
    /^https?:\/\//.test(p) ? (
      <a key={i} href={p} target="_blank" rel="noopener noreferrer" className="break-url">
        {p}
      </a>
    ) : (
      p
    )
  );
}

export type TableCell = string | { text: string; tone?: Tone } | ReactNode;

function renderCell(cell: TableCell): ReactNode {
  if (cell !== null && typeof cell === "object" && !Array.isArray(cell) && "text" in (cell as object) && !(cell as { $$typeof?: unknown }).$$typeof) {
    const c = cell as { text: string; tone?: Tone };
    return <span className={c.tone ? `tone-text tone-${c.tone}` : undefined}>{c.text}</span>;
  }
  return cell as ReactNode;
}

export function Table({
  columns,
  rows,
  align,
  emphasis,
}: {
  columns: readonly string[];
  rows: readonly (readonly TableCell[])[];
  align?: readonly ("auto" | "start" | "end")[];
  emphasis?: number;
}) {
  const cls = (i: number) => {
    const a = align?.[i] ?? "auto";
    return [a === "end" ? "align-end" : a === "start" ? "align-start" : "", emphasis === i ? "emph" : ""].filter(Boolean).join(" ");
  };
  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            {columns.map((c, i) => (
              <th key={i} className={cls(i)} scope="col">
                {c}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((r, ri) => (
            <tr key={ri}>
              {r.map((cell, ci) => (
                <td key={ci} className={cls(ci)}>
                  {renderCell(cell)}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function Metrics({
  metrics,
}: {
  metrics: readonly { value: number | string; label: string; detail?: string; tone?: Tone }[];
}) {
  return (
    <div className="metrics">
      {metrics.map((m, i) => (
        <div className="metric" key={i}>
          <div className="metric-value">{typeof m.value === "number" ? m.value.toLocaleString("en-US") : m.value}</div>
          <div className="metric-label">{m.label}</div>
          {m.detail && <div className={`metric-detail${m.tone ? ` tone-text tone-${m.tone}` : ""}`}>{m.detail}</div>}
        </div>
      ))}
    </div>
  );
}

export function Grid({ columns = 2, children }: { columns?: number; children?: ReactNode }) {
  return (
    <div className="grid" style={{ ["--cols" as string]: columns } as CSSProperties}>
      {children}
    </div>
  );
}

export function Bars({
  bars,
  emphasis,
}: {
  bars: readonly { label: string; value: number; display: string; meta?: string }[];
  emphasis?: number | "none";
}) {
  if (bars.length === 0) return null;
  const max = Math.max(...bars.map((b) => b.value), 0);
  const emph = emphasis === "none" ? -1 : emphasis ?? bars.findIndex((b) => b.value === max);
  return (
    <div className="bars" role="img" aria-label={bars.map((b) => `${b.label}: ${b.display}`).join(", ")}>
      {bars.map((b, i) => (
        <div className="bar-row" key={i}>
          <div className="bar-label" title={b.label}>
            {b.label}
          </div>
          <div className="bar-track">
            <div
              className={`bar-fill${i === emph ? " emph" : ""}`}
              style={{ width: max > 0 ? `${(Math.max(0, b.value) / max) * 100}%` : "0%" }}
            />
          </div>
          <div className="bar-value">
            {b.display}
            {b.meta && <span className="bar-meta"> · {b.meta}</span>}
          </div>
        </div>
      ))}
    </div>
  );
}

export function Columns({
  points,
  emphasis,
}: {
  points: readonly { label: string; value: number; display?: string }[];
  emphasis?: number | "none";
}) {
  if (points.length === 0) return null;
  const max = Math.max(...points.map((p) => p.value), 0);
  const emph = emphasis === "none" ? -1 : emphasis ?? points.findIndex((p) => p.value === max);
  return (
    <div className="columns" role="img" aria-label={points.map((p) => `${p.label}: ${p.display ?? p.value}`).join(", ")}>
      {points.map((p, i) => (
        <div className="column" key={i}>
          <div className="column-value">{p.display ?? String(p.value)}</div>
          <div className="column-area">
            <div
              className={`column-fill${i === emph ? " emph" : ""}`}
              style={{ height: max > 0 ? `${(Math.max(0, p.value) / max) * 100}%` : "0%" }}
            />
          </div>
          <div className="column-label">{p.label}</div>
        </div>
      ))}
    </div>
  );
}

const PIE_COLORS = ["var(--series-1)", "var(--series-2)", "var(--series-3)", "var(--series-other)"];

export function Pie({
  parts,
  total,
  label,
}: {
  parts: readonly { label: string; value: number; display?: string }[];
  total?: boolean | number | string;
  label?: string;
}) {
  const vals = parts.map((p) => Math.max(0, p.value));
  const sum = vals.reduce((a, b) => a + b, 0);
  const R = 60;
  const C = 2 * Math.PI * R;
  let offset = 0;
  const totalText = total === true ? sum.toLocaleString("en-US") : typeof total === "number" ? total.toLocaleString("en-US") : total;
  return (
    <div className="pie">
      <svg viewBox="0 0 160 160" width="160" height="160" role="img" aria-label={parts.map((p, i) => `${p.label}: ${p.display ?? vals[i]}`).join(", ")}>
        <circle cx="80" cy="80" r={R} fill="none" stroke="var(--track)" strokeWidth="22" />
        {sum > 0 &&
          vals.map((v, i) => {
            const len = (v / sum) * C;
            const el = (
              <circle
                key={i}
                cx="80"
                cy="80"
                r={R}
                fill="none"
                stroke={PIE_COLORS[Math.min(i, PIE_COLORS.length - 1)]}
                strokeWidth="22"
                strokeDasharray={`${len} ${C - len}`}
                strokeDashoffset={-offset}
                transform="rotate(-90 80 80)"
              />
            );
            offset += len;
            return el;
          })}
        {totalText !== undefined && totalText !== false && (
          <text x="80" y={label ? 78 : 86} textAnchor="middle" className="pie-total">
            {totalText}
          </text>
        )}
        {label && (
          <text x="80" y="96" textAnchor="middle" className="pie-label">
            {label}
          </text>
        )}
      </svg>
      <ul className="legend">
        {parts.map((p, i) => (
          <li key={i}>
            <span className="swatch" style={{ background: PIE_COLORS[Math.min(i, PIE_COLORS.length - 1)] }} />
            <span>{p.label}</span>
            <span className="legend-value">
              {p.display ?? String(vals[i])}
              {sum > 0 ? ` (${Math.round((vals[i] / sum) * 100)}%)` : ""}
            </span>
          </li>
        ))}
      </ul>
    </div>
  );
}

export function CodeBlock({ children, maxHeight }: { children: string; language?: string; maxHeight?: number }) {
  const [copied, setCopied] = useState<"idle" | "done" | "fail">("idle");
  const copy = async () => {
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(children);
      } else {
        const ta = document.createElement("textarea");
        ta.value = children;
        ta.style.position = "fixed";
        ta.style.opacity = "0";
        document.body.appendChild(ta);
        ta.select();
        const ok = document.execCommand("copy");
        document.body.removeChild(ta);
        if (!ok) throw new Error("copy failed");
      }
      setCopied("done");
    } catch {
      setCopied("fail");
    }
    setTimeout(() => setCopied("idle"), 2000);
  };
  return (
    <div className="codeblock">
      <button type="button" className="btn btn-quiet copy-btn" onClick={copy} aria-label="Copy to clipboard">
        {copied === "done" ? "Copied" : copied === "fail" ? "Copy failed" : "Copy"}
      </button>
      <pre style={maxHeight ? { maxHeight, overflow: "auto" } : undefined}>
        <code>{children}</code>
      </pre>
    </div>
  );
}

export function Button({
  label,
  onClick,
  variant = "quiet",
}: {
  label: string;
  onClick: () => unknown;
  variant?: "primary" | "quiet";
  icon?: string;
}) {
  return (
    <button type="button" className={`btn ${variant === "primary" ? "btn-primary" : "btn-quiet"}`} onClick={() => onClick()}>
      {label}
    </button>
  );
}

export function Input({
  label,
  value,
  onChange,
  placeholder,
  type = "text",
}: {
  label?: string;
  value: string;
  onChange: (value: string) => void;
  placeholder?: string;
  type?: "text" | "number";
}) {
  return (
    <label className="field">
      {label && <span className="field-label">{label}</span>}
      <input
        type={type}
        inputMode={type === "number" ? "decimal" : undefined}
        step={type === "number" ? "any" : undefined}
        value={value}
        placeholder={placeholder}
        onChange={(e: ChangeEvent<HTMLInputElement>) => onChange(e.target.value)}
      />
    </label>
  );
}

export function Select<T extends string = string>({
  label,
  options,
  value,
  onChange,
}: {
  label?: string;
  options: readonly (T | { value: T; label: string })[];
  value: T;
  onChange: (value: T) => void;
  placeholder?: string;
  disabled?: boolean;
}) {
  return (
    <label className="field">
      {label && <span className="field-label">{label}</span>}
      <select value={value} onChange={(e: ChangeEvent<HTMLSelectElement>) => onChange(e.target.value as T)}>
        {options.map((o) => {
          const v = typeof o === "string" ? o : o.value;
          const l = typeof o === "string" ? o : o.label;
          return (
            <option key={v} value={v}>
              {l}
            </option>
          );
        })}
      </select>
    </label>
  );
}

export function Toggle({ label, value, onChange }: { label?: string; value: boolean; onChange: (value: boolean) => void }) {
  return (
    <label className="toggle">
      <input type="checkbox" role="switch" checked={value} onChange={(e: ChangeEvent<HTMLInputElement>) => onChange(e.target.checked)} />
      {label && <span>{label}</span>}
    </label>
  );
}

export function Segmented<T extends string = string>({
  options,
  value,
  onChange,
}: {
  options: readonly (T | { value: T; label: string; count?: number })[];
  value: T;
  onChange: (value: T) => void;
}) {
  return (
    <div className="segmented" role="group">
      {options.map((o) => {
        const v = typeof o === "string" ? o : o.value;
        const l = typeof o === "string" ? o : o.label;
        const count = typeof o === "string" ? undefined : o.count;
        return (
          <button
            type="button"
            key={v}
            className={`segment${v === value ? " active" : ""}`}
            aria-pressed={v === value}
            onClick={() => onChange(v)}
          >
            {l}
            {count !== undefined && <span className="segment-count">{count}</span>}
          </button>
        );
      })}
    </div>
  );
}

export function Properties({ items }: { items: readonly { label: string; value: ReactNode }[] }) {
  return (
    <dl className="properties">
      {items.map((it, i) => (
        <div className="property" key={i}>
          <dt>{it.label}</dt>
          <dd>{it.value}</dd>
        </div>
      ))}
    </dl>
  );
}

export function TableOfContents({ items, title = "On this page" }: { items: readonly { label: string; id?: string; depth?: number }[]; title?: string }) {
  if (items.length === 0) return null;
  return (
    <nav className="toc" aria-label={title}>
      <div className="toc-title">{title}</div>
      <ol>
        {items.map((it, i) => (
          <li key={i} style={{ paddingLeft: (it.depth ?? 0) * 16 }}>
            <a href={`#${it.id ?? ""}`}>{it.label}</a>
          </li>
        ))}
      </ol>
    </nav>
  );
}

export function LinkCards({ links }: { links: readonly { title: string; site?: string; href: string }[]; numbered?: boolean }) {
  return (
    <div className="linkcards">
      {links.map((l, i) => (
        <a className="linkcard" key={i} href={l.href} target="_blank" rel="noopener noreferrer">
          <span className="linkcard-title">{l.title}</span>
          {l.site && <span className="linkcard-site">{l.site}</span>}
        </a>
      ))}
    </div>
  );
}

export function Equation({ children, label }: { children?: ReactNode; label?: string }) {
  return (
    <div className="equation">
      <span className="equation-terms">{children}</span>
      {label && <span className="equation-label">{label}</span>}
    </div>
  );
}

export function Frac({ num, den }: { num: ReactNode; den: ReactNode }) {
  return (
    <span className="frac">
      <span className="frac-num">{num}</span>
      <span className="frac-den">{den}</span>
    </span>
  );
}

export function Paren({ open = "(", close = ")", children }: { open?: string; close?: string; children?: ReactNode }) {
  return (
    <span className="paren">
      <span className="paren-delim">{open}</span>
      {children}
      <span className="paren-delim">{close}</span>
    </span>
  );
}

export function BackToTop() {
  const [show, setShow] = useState(false);
  useEffect(() => {
    const onScroll = () => setShow(window.scrollY > 600);
    window.addEventListener("scroll", onScroll, { passive: true });
    onScroll();
    return () => window.removeEventListener("scroll", onScroll);
  }, []);
  if (!show) return null;
  return (
    <button type="button" className="btn btn-quiet back-to-top" onClick={() => window.scrollTo({ top: 0, behavior: "smooth" })} aria-label="Back to top">
      ↑ Top
    </button>
  );
}
