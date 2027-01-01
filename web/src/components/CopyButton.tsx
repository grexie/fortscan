import React, { useState } from "react";
import { Check, Copy } from "lucide-react";
import { Link } from "react-router-dom";
import { shortenHash } from "../codec/fip4";
import { useApp } from "../context/AppContext";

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
      title={copied ? "Copied" : `Copy ${label || value}`}
      className={`inline-flex items-center gap-1 rounded p-0.5 text-[#9CA3AF] transition-colors hover:text-[#374151] dark:text-[#6E7681] dark:hover:text-[#D1D5DB] ${className}`}
    >
      {copied ? (
        <Check className="h-3.5 w-3.5 text-[#198754] dark:text-[#56D39A]" />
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
  const { netPath } = useApp();
  const display = full ? value : shortenHash(value, start, end);
  const resolvedTo = to ? netPath(to) : undefined;
  return (
    <span className={`inline-flex max-w-full min-w-0 items-center gap-1 font-mono tabular-nums ${className}`}>
      {resolvedTo ? (
        <Link
          to={resolvedTo}
          title={value}
          className={full ? "fs-link break-all" : "fs-link whitespace-nowrap"}
        >
          {display}
        </Link>
      ) : (
        <span title={value} className={full ? "break-all" : "whitespace-nowrap"}>
          {display}
        </span>
      )}
      {copy && value && <CopyButton value={value} className="shrink-0" />}
    </span>
  );
};
