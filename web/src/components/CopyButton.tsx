import React, { useState } from "react";
import { Check, Copy } from "lucide-react";
import { Link } from "react-router-dom";
import { shortenHash } from "../codec/fip4";

export const CopyButton: React.FC<{
  value: string;
  label?: string;
  className?: string;
}> = ({ value, label, className = "" }) => {
  const [copied, setCopied] = useState(false);

  const onCopy = async (e: React.MouseEvent) => {
    e.preventDefault();
    e.stopPropagation();
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      // clipboard unavailable
    }
  };

  return (
    <button
      type="button"
      onClick={onCopy}
      title={copied ? "Copied!" : `Copy ${label || value}`}
      className={`inline-flex items-center gap-1 rounded px-1 py-0.5 text-slate-400 transition hover:bg-slate-100 hover:text-slate-700 dark:hover:bg-slate-800 dark:hover:text-slate-200 ${className}`}
    >
      {copied ? (
        <Check className="h-3.5 w-3.5 text-emerald-500" />
      ) : (
        <Copy className="h-3.5 w-3.5" />
      )}
      {label && <span className="text-[11px]">{copied ? "Copied" : label}</span>}
    </button>
  );
};

export const HashText: React.FC<{
  value: string;
  to?: string;
  full?: boolean;
  start?: number;
  end?: number;
  copy?: boolean;
  className?: string;
}> = ({ value, to, full = false, start = 10, end = 6, copy = true, className = "" }) => {
  const display = full ? value : shortenHash(value, start, end);
  return (
    <span className={`inline-flex items-center gap-1 font-mono tabular-nums ${className}`}>
      {to ? (
        <Link
          to={to}
          title={value}
          className="text-brand-600 hover:text-brand-500 hover:underline dark:text-brand-400 dark:hover:text-brand-300"
        >
          {display}
        </Link>
      ) : (
        <span title={value} className={full ? "break-all" : ""}>
          {display}
        </span>
      )}
      {copy && value && <CopyButton value={value} />}
    </span>
  );
};
