import React, { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { CheckCircle2, FileCode2, Search, ShieldCheck } from "lucide-react";
import { fortscanApi } from "../api/client";
import type { ContractRecord } from "../api/types";
import { useApp } from "../context/AppContext";
import { HashText } from "../components/CopyButton";
import { PrivacyBadge, StandardPill } from "../components/PrivacyBadge";
import { isShieldedContract } from "../codec/standards";

const CATEGORIES = [
  { id: "ALL", label: "All Contracts" },
  { id: "FRC20", label: "FRC-20" },
  { id: "FRC721", label: "FRC-721" },
  { id: "FRC1155", label: "FRC-1155" },
  { id: "FRC4626", label: "FRC-4626" },
  { id: "FRC34", label: "FRC-34 (Shielded)" },
  { id: "FRC734", label: "FRC-734 (Private NFT)" },
  { id: "FRC3455", label: "FRC-3455" },
  { id: "FRC2634", label: "FRC-2634" },
  { id: "FRC4634", label: "FRC-4634" },
  { id: "FRC134", label: "FRC-134 Settlement" },
  { id: "FRC135", label: "FRC-135 Alias" },
];

export const ContractsDirectoryPage: React.FC = () => {
  const { chainId } = useApp();
  const [category, setCategory] = useState("ALL");
  const [filterText, setFilterText] = useState("");
  const [items, setItems] = useState<ContractRecord[]>([]);
  const [source, setSource] = useState<"dynamodb" | "seed">("dynamodb");
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let active = true;
    const load = async () => {
      setLoading(true);
      const res = await fortscanApi.getContractsDirectory(chainId, category, 100);
      if (active) {
        setItems(res.items);
        setSource(res.source);
        setLoading(false);
      }
    };
    void load();
    return () => {
      active = false;
    };
  }, [chainId, category]);

  const visible = items.filter((c) => {
    const q = filterText.trim().toLowerCase();
    if (!q) return true;
    return `${c.name ?? ""} ${c.symbol ?? ""} ${c.address} ${c.interfaces.join(" ")}`
      .toLowerCase()
      .includes(q);
  });

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="flex items-center gap-2 text-xl font-bold text-slate-900 dark:text-white">
            <FileCode2 className="h-5 w-5 text-brand-500" />
            Contracts & Tokens Directory
          </h1>
          <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
            FRC-165 indexed contracts across public-holder standards and FIP-114 Level 2 shielded ZK-STARK standards.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <span className="fs-pill-muted font-mono text-[10px]">
            Index: {source === "dynamodb" ? `fortscan_${chainId}_directory` : "Maranaia Fixtures"}
          </span>
          <Link to="/verify" className="fs-btn-primary">
            <ShieldCheck className="h-3.5 w-3.5" />
            Verify Forlica Source
          </Link>
        </div>
      </div>

      {/* Category Filter Bar + Search */}
      <div className="fs-card p-4 space-y-3">
        <div className="flex flex-wrap gap-1.5">
          {CATEGORIES.map((c) => (
            <button
              key={c.id}
              type="button"
              onClick={() => setCategory(c.id)}
              className={`rounded-lg px-2.5 py-1.5 text-xs font-semibold transition ${
                category === c.id
                  ? "bg-brand-600 text-white"
                  : "border border-slate-200 bg-white text-slate-600 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800/80 dark:text-slate-300"
              }`}
            >
              {c.label}
            </button>
          ))}
        </div>

        <div className="relative max-w-md">
          <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-400" />
          <input
            type="text"
            value={filterText}
            onChange={(e) => setFilterText(e.target.value)}
            placeholder="Filter by token name, symbol, or fort1... address"
            className="fs-input pl-8 text-xs"
          />
        </div>
      </div>

      {/* Directory Table */}
      <div className="fs-card overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-200 bg-slate-50 text-[11px] uppercase tracking-wider text-slate-500 dark:border-slate-800 dark:bg-slate-900/50 dark:text-slate-400">
              <tr>
                <th className="px-4 py-3">Contract / Token</th>
                <th className="px-4 py-3">Address</th>
                <th className="px-4 py-3">FRC-165 Standards</th>
                <th className="px-4 py-3">Privacy Class</th>
                <th className="px-4 py-3">Deploy Block</th>
                <th className="px-4 py-3">Source</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
              {loading ? (
                <tr>
                  <td colSpan={6} className="px-4 py-10 text-center text-slate-500 dark:text-slate-400">
                    Querying fortscan_{chainId}_directory...
                  </td>
                </tr>
              ) : visible.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-4 py-10 text-center text-slate-500 dark:text-slate-400">
                    No indexed contracts match this filter yet.
                  </td>
                </tr>
              ) : (
                visible.map((c) => {
                  const shielded = isShieldedContract(c.interfaces || []);
                  return (
                    <tr key={c.address} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/30">
                      <td className="px-4 py-3">
                        <Link
                          to={`/contract/${c.address}`}
                          className="font-semibold text-slate-900 hover:text-brand-600 dark:text-white dark:hover:text-brand-400"
                        >
                          {c.name || "Unnamed Contract"}
                          {c.symbol ? (
                            <span className="ml-1.5 font-mono text-[11px] text-slate-500 dark:text-slate-400">
                              ({c.symbol})
                            </span>
                          ) : null}
                        </Link>
                        {c.description && (
                          <div className="mt-0.5 max-w-xs truncate text-[11px] text-slate-500 dark:text-slate-400">
                            {c.description}
                          </div>
                        )}
                      </td>
                      <td className="px-4 py-3">
                        <HashText value={c.address} to={`/contract/${c.address}`} start={12} end={6} />
                      </td>
                      <td className="px-4 py-3">
                        <div className="flex flex-wrap gap-1">
                          {(c.interfaces || [])
                            .filter((i) => i !== "FRC165")
                            .map((i) => (
                              <StandardPill key={i} standard={i} />
                            ))}
                          {(!c.interfaces || c.interfaces.filter((i) => i !== "FRC165").length === 0) && (
                            <span className="fs-pill-muted">Custom Wasm</span>
                          )}
                        </div>
                      </td>
                      <td className="px-4 py-3">
                        {shielded ? (
                          <PrivacyBadge kind="shielded" />
                        ) : (
                          <PrivacyBadge kind="scoped" />
                        )}
                      </td>
                      <td className="px-4 py-3 font-mono tabular-nums">
                        {c.deploy_height > 0 ? (
                          <Link
                            to={`/block/${c.deploy_height}`}
                            className="text-brand-600 hover:underline dark:text-brand-400"
                          >
                            #{c.deploy_height.toLocaleString()}
                          </Link>
                        ) : (
                          "—"
                        )}
                      </td>
                      <td className="px-4 py-3">
                        {c.verified ? (
                          <span className="inline-flex items-center gap-1 font-semibold text-emerald-600 dark:text-emerald-400">
                            <CheckCircle2 className="h-3.5 w-3.5" /> Verified
                          </span>
                        ) : (
                          <Link
                            to={`/verify?address=${c.address}`}
                            className="text-slate-400 hover:text-brand-500 hover:underline"
                          >
                            Verify →
                          </Link>
                        )}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
