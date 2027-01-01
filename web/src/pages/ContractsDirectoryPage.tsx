import React, { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { CheckCircle2, Search } from "lucide-react";
import { fortscanApi } from "../api/client";
import type { ContractRecord } from "../api/types";
import { useApp } from "../context/AppContext";
import { HashText } from "../components/CopyButton";
import { PrivacyBadge, StandardPill } from "../components/PrivacyBadge";
import { isShieldedContract } from "../codec/standards";

const CATEGORIES = [
  { id: "ALL", label: "All" },
  { id: "FRC20", label: "FRC-20" },
  { id: "FRC721", label: "FRC-721" },
  { id: "FRC1155", label: "FRC-1155" },
  { id: "FRC4626", label: "FRC-4626" },
  { id: "FRC34", label: "FRC-34" },
  { id: "FRC734", label: "FRC-734" },
  { id: "FRC3455", label: "FRC-3455" },
  { id: "FRC2634", label: "FRC-2634" },
  { id: "FRC4634", label: "FRC-4634" },
  { id: "FRC134", label: "FRC-134" },
  { id: "FRC135", label: "FRC-135" },
];

export const ContractsDirectoryPage: React.FC = () => {
  const { chainId, netPath } = useApp();
  const [searchParams, setSearchParams] = useSearchParams();
  const initialCat = searchParams.get("cat") || "ALL";
  const [category, setCategory] = useState(initialCat);
  const [filterText, setFilterText] = useState("");
  const [items, setItems] = useState<ContractRecord[]>([]);
  const [source, setSource] = useState<"dynamodb" | "seed">("dynamodb");
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    const qCat = searchParams.get("cat") || "ALL";
    setCategory(qCat);
  }, [searchParams]);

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

  const selectCategory = (id: string) => {
    setCategory(id);
    if (id === "ALL") setSearchParams({});
    else setSearchParams({ cat: id });
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#E5E5E0] pb-3.5 dark:border-[#20242C]">
        <h1 className="text-[19px] font-semibold tracking-tight text-[#111113] dark:text-white">
          Verified Contracts & Tokens
        </h1>
        <Link to={netPath("/verify")} className="fs-btn-primary">
          Verify & Publish Source
        </Link>
      </div>

      {/* Directory Card with inline filter bar (Routescan table layout) */}
      <div className="fs-card overflow-hidden">
        <div className="space-y-3 border-b border-[#E5E5E0] p-4 dark:border-[#20242C]">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap gap-1">
              {CATEGORIES.map((c) => (
                <button
                  key={c.id}
                  type="button"
                  onClick={() => selectCategory(c.id)}
                  className={`rounded-md px-2.5 py-1 text-[12px] font-medium transition-colors ${
                    category === c.id
                      ? "bg-[#111113] text-white dark:bg-[#EAECEF] dark:text-[#0C0D10]"
                      : "border border-[#E5E5E0] bg-white text-[#4B5563] hover:bg-[#F3F4F6] dark:border-[#282D37] dark:bg-[#171A21] dark:text-[#9CA3AF] dark:hover:bg-[#20242E]"
                  }`}
                >
                  {c.label}
                </button>
              ))}
            </div>

            <div className="relative w-full sm:w-64">
              <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#9CA3AF]" />
              <input
                type="text"
                value={filterText}
                onChange={(e) => setFilterText(e.target.value)}
                placeholder="Filter by name, symbol, fort1..."
                className="fs-input pl-8 text-[12px]"
              />
            </div>
          </div>

          <div className="flex items-center justify-between text-[12px] text-[#71717A] dark:text-[#8B949E]">
            <span>
              Showing <strong className="font-mono text-[#111113] dark:text-white">{visible.length}</strong> indexed contracts
            </span>
            <span className="font-mono text-[11px]">
              {source === "dynamodb" ? `fortscan_${chainId}_directory` : "Maranaia Registry"}
            </span>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="fs-table">
            <thead>
              <tr>
                <th>Contract / Token</th>
                <th>Address</th>
                <th>FRC-165 Standards</th>
                <th>Privacy Model</th>
                <th>Deploy Block</th>
                <th>Source</th>
              </tr>
            </thead>
            <tbody>
              {loading ? (
                <tr>
                  <td colSpan={6} className="py-10 text-center text-[#71717A] dark:text-[#8B949E]">
                    Loading contracts directory…
                  </td>
                </tr>
              ) : visible.length === 0 ? (
                <tr>
                  <td colSpan={6} className="py-10 text-center text-[#71717A] dark:text-[#8B949E]">
                    No contracts match this filter.
                  </td>
                </tr>
              ) : (
                visible.map((c) => {
                  const shielded = isShieldedContract(c.interfaces || []);
                  return (
                    <tr key={c.address}>
                      <td className="max-w-[200px] sm:max-w-[250px]">
                        <div className="flex min-w-0 items-center gap-1.5">
                          <Link
                            to={netPath(`/contract/${c.address}`)}
                            title={c.name || "Unnamed Contract"}
                            className="truncate font-medium text-[#111113] hover:text-[#4E2A9E] dark:text-white dark:hover:text-[#C4B5FD]"
                          >
                            {c.name || "Unnamed Contract"}
                          </Link>
                          {c.symbol ? (
                            <span className="shrink-0 font-mono text-[11.5px] text-[#71717A] dark:text-[#8B949E]">
                              ({c.symbol})
                            </span>
                          ) : null}
                        </div>
                        {c.description && (
                          <div className="mt-0.5 truncate text-[11.5px] text-[#71717A] dark:text-[#8B949E]">
                            {c.description}
                          </div>
                        )}
                      </td>
                      <td className="whitespace-nowrap">
                        <HashText value={c.address} to={`/contract/${c.address}`} start={12} end={6} />
                      </td>
                      <td>
                        <div className="flex flex-wrap gap-1">
                          {(c.interfaces || [])
                            .filter((i) => i !== "FRC165")
                            .map((i) => (
                              <StandardPill key={i} standard={i} />
                            ))}
                          {(!c.interfaces ||
                            c.interfaces.filter((i) => i !== "FRC165").length === 0) && (
                            <span className="fs-pill-muted">Custom Wasm</span>
                          )}
                        </div>
                      </td>
                      <td className="whitespace-nowrap">
                        <PrivacyBadge kind={shielded ? "shielded" : "scoped"} />
                      </td>
                      <td className="whitespace-nowrap font-mono tabular-nums">
                        {c.deploy_height > 0 ? (
                          <Link to={netPath(`/block/${c.deploy_height}`)} className="fs-link">
                            {c.deploy_height.toLocaleString()}
                          </Link>
                        ) : (
                          "-"
                        )}
                      </td>
                      <td className="whitespace-nowrap">
                        {c.verified ? (
                          <span className="inline-flex whitespace-nowrap items-center gap-1 text-[12px] font-medium text-[#198754] dark:text-[#56D39A]">
                            <CheckCircle2 className="h-3.5 w-3.5 shrink-0" /> Verified
                          </span>
                        ) : (
                          <Link to={netPath(`/verify?address=${c.address}`)} className="fs-link whitespace-nowrap text-[12px]">
                            Verify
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
