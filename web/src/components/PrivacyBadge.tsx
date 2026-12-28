import React from "react";
import { CheckCircle2, Lock, ShieldCheck, Layers, Sparkles } from "lucide-react";
import { getStandardInfo } from "../codec/standards";

export const PrivacyBadge: React.FC<{
  kind: "shielded" | "scoped" | "certified" | "verified" | "proxy";
  label?: string;
}> = ({ kind, label }) => {
  if (kind === "shielded") {
    return (
      <span className="fs-pill-shielded">
        <Lock className="h-3 w-3" />
        {label ?? "FULLY SHIELDED"}
      </span>
    );
  }
  if (kind === "scoped") {
    return (
      <span className="fs-pill-scoped">
        <Layers className="h-3 w-3" />
        {label ?? "CONTRACT-SCOPED"}
      </span>
    );
  }
  if (kind === "certified") {
    return (
      <span className="fs-pill-certified">
        <ShieldCheck className="h-3 w-3" />
        {label ?? "CONSENSUS CERTIFIED"}
      </span>
    );
  }
  if (kind === "proxy") {
    return (
      <span className="fs-pill-certified">
        <Sparkles className="h-3 w-3" />
        {label ?? "FIP-1967 PROXY"}
      </span>
    );
  }
  return (
    <span className="fs-pill-shielded">
      <CheckCircle2 className="h-3 w-3" />
      {label ?? "VERIFIED"}
    </span>
  );
};

export const StandardPill: React.FC<{ standard: string }> = ({ standard }) => {
  const info = getStandardInfo(standard);
  if (!info) {
    return <span className="fs-pill-muted">{standard}</span>;
  }
  const cls =
    info.privacyClass === "shielded-l2"
      ? "fs-pill-shielded"
      : info.privacyClass === "public-holders"
        ? "fs-pill-scoped"
        : info.privacyClass === "settlement"
          ? "fs-pill-certified"
          : "fs-pill-muted";
  return (
    <span className={cls} title={`${info.title} (${info.interfaceId})`}>
      {info.label}
    </span>
  );
};
