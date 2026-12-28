import React from "react";
import { CheckCircle2, Lock, ShieldCheck } from "lucide-react";
import { getStandardInfo } from "../codec/standards";

export const PrivacyBadge: React.FC<{
  kind: "shielded" | "scoped" | "certified" | "verified" | "proxy";
  label?: string;
}> = ({ kind, label }) => {
  if (kind === "shielded") {
    return (
      <span className="fs-pill-shielded">
        <Lock className="h-3 w-3" />
        {label ?? "Shielded"}
      </span>
    );
  }
  if (kind === "scoped") {
    return <span className="fs-pill-scoped">{label ?? "Contract-Scoped"}</span>;
  }
  if (kind === "certified") {
    return (
      <span className="fs-pill-certified">
        <ShieldCheck className="h-3 w-3" />
        {label ?? "BFT Certified"}
      </span>
    );
  }
  if (kind === "proxy") {
    return <span className="fs-pill-certified">{label ?? "FIP-1967 Proxy"}</span>;
  }
  return (
    <span className="fs-pill-shielded">
      <CheckCircle2 className="h-3 w-3" />
      {label ?? "Verified"}
    </span>
  );
};

export const StandardPill: React.FC<{ standard: string }> = ({ standard }) => {
  const info = getStandardInfo(standard);
  if (!info) {
    return <span className="fs-pill-muted font-mono">{standard}</span>;
  }
  const cls =
    info.privacyClass === "shielded-l2"
      ? "fs-pill-shielded font-mono"
      : info.privacyClass === "settlement"
        ? "fs-pill-certified font-mono"
        : "fs-pill-muted font-mono";
  return (
    <span className={cls} title={`${info.title} (${info.interfaceId})`}>
      {info.label}
    </span>
  );
};
