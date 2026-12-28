import React, { useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { CheckCircle2, Layers, ShieldAlert, XCircle } from "lucide-react";
import { fortscanApi } from "../api/client";
import type { TagActivityRecord } from "../api/types";
import { useApp } from "../context/AppContext";
import { HashText } from "../components/CopyButton";
import { PrivacyBadge } from "../components/PrivacyBadge";
import { formatRelativeTime } from "../codec/fip4";
import { lookupSelectorName } from "../codec/standards";

export const TagActivityPage: React.FC = () => {
  const { hex = "" } = useParams();
  const { chainId } = useApp();
  const cleanHex = hex.replace(/^0x/i, "").toLowerCase();

  const [activity, setActivity] = useState<TagActivityRecord[]>([]);
  const [nullifierSpent, setNullifierSpent] = useState<boolean | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let active = true;
    const load = async () => {
      setLoading(true);
      const [actRes, nfRes] = await Promise.allSettled([
        fortscanApi.getTagActivity(chainId, cleanHex, 100),
        /^[0-9a-f]{64}$/.test(cleanHex)
          ? fortscanApi.getNullifier(chainId, cleanHex)
          : Promise.reject(new Error("not 32 bytes")),
      ]);
      if (!active) return;
      if (actRes.status === "fulfilled") setActivity(actRes.value.items || []);
      if (nfRes.status === "fulfilled") setNullifierSpent(nfRes.value.spent);
      setLoading(false);
    };
    void load();
    return () => {
      active = false;
    };
  }, [chainId, cleanHex]);

  return (
    <div className="space-y-5">
      <div>
        <div className="flex flex-wrap items-center gap-2">
          <h1 className="flex items-center gap-2 text-xl font-bold text-slate-900 dark:text-white">
            <Layers className="h-5 w-5 text-amber-500" />
            Contract-Scoped <code>tag32</code> Activity
          </h1>
          <PrivacyBadge kind="scoped" />
          {nullifierSpent === true && (
            <span className="fs-pill-certified">Also Matched as Spent Nullifier</span>
          )}
        </div>
        <div className="mt-1.5 text-xs">
          <HashText value={`0x${cleanHex}`} full />
        </div>
        <p className="mt-2 max-w-2xl text-xs text-slate-500 dark:text-slate-400">
          In Fortitude, each user derives an unlinkable 32-byte <code>caller_tag</code> scoped per
          contract. A <code>tag32</code> never reveals a user's shielded wallet address or native FORT
          balance.
        </p>
      </div>

      <div className="fs-card overflow-hidden">
        <div className="fs-card-header">
          <h2 className="text-xs font-bold uppercase tracking-wider text-slate-500 dark:text-slate-400">
            Indexed Activity ({activity.length}) · fortscan_{chainId}_tag_activity
          </h2>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-200 bg-slate-50 text-[11px] uppercase tracking-wider text-slate-500 dark:border-slate-800 dark:bg-slate-900/50 dark:text-slate-400">
              <tr>
                <th className="px-4 py-3">Tx Hash</th>
                <th className="px-4 py-3">Contract</th>
                <th className="px-4 py-3">Method / Event</th>
                <th className="px-4 py-3">Age</th>
                <th className="px-4 py-3">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
              {loading ? (
                <tr>
                  <td colSpan={5} className="px-4 py-10 text-center text-slate-500 dark:text-slate-400">
                    Querying tag32 activity index...
                  </td>
                </tr>
              ) : activity.length === 0 ? (
                <tr>
                  <td colSpan={5} className="px-4 py-10 text-center text-slate-500 dark:text-slate-400">
                    <ShieldAlert className="mx-auto mb-2 h-5 w-5 text-slate-400" />
                    No indexed contract calls or events recorded for this <code>tag32</code> yet.
                  </td>
                </tr>
              ) : (
                activity.map((item) => {
                  const selName = lookupSelectorName(item.selector);
                  return (
                    <tr key={`${item.tx_order}-${item.tx_hash}`} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/30">
                      <td className="px-4 py-3">
                        <HashText value={`0x${item.tx_hash}`} to={`/tx/${item.tx_hash}`} />
                      </td>
                      <td className="px-4 py-3">
                        <HashText value={item.contract_address} to={`/contract/${item.contract_address}`} />
                      </td>
                      <td className="px-4 py-3">
                        <span className="fs-pill-scoped font-mono">
                          {selName ? selName.split("(")[0] : item.event_kind || item.selector || "call"}
                        </span>
                      </td>
                      <td className="px-4 py-3 whitespace-nowrap text-slate-500 dark:text-slate-400">
                        {formatRelativeTime(item.timestamp_ms)}
                      </td>
                      <td className="px-4 py-3">
                        {item.success ? (
                          <span className="inline-flex items-center gap-1 font-semibold text-emerald-600 dark:text-emerald-400">
                            <CheckCircle2 className="h-3.5 w-3.5" /> Success
                          </span>
                        ) : (
                          <span className="inline-flex items-center gap-1 font-semibold text-rose-600 dark:text-rose-400">
                            <XCircle className="h-3.5 w-3.5" /> Reverted
                          </span>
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
