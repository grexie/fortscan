import React, { useEffect, useState } from "react";
import { useParams } from "react-router-dom";
import { fortscanApi } from "../api/client";
import type { TagActivityRecord } from "../api/types";
import { useApp } from "../context/AppContext";
import { HashText } from "../components/CopyButton";
import { PrivacyBadge } from "../components/PrivacyBadge";
import { RelativeTime } from "../components/RelativeTime";
import { lookupSelectorName } from "../codec/standards";

export const TagActivityPage: React.FC = () => {
  const { hex = "" } = useParams();
  const { chainId } = useApp();
  const cleanHex = hex.replace(/^0x/i, "").toLowerCase();

  const [activity, setActivity] = useState<TagActivityRecord[]>([]);
  const [restrictedReason, setRestrictedReason] = useState<string | null>(null);
  const [nullifierSpent, setNullifierSpent] = useState<boolean | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let active = true;
    const load = async () => {
      setLoading(true);
      setRestrictedReason(null);
      const [actRes, nfRes] = await Promise.allSettled([
        fortscanApi.getTagActivity(chainId, cleanHex, 100),
        /^[0-9a-f]{64}$/.test(cleanHex)
          ? fortscanApi.getNullifier(chainId, cleanHex)
          : Promise.reject(new Error("not 32 bytes")),
      ]);
      if (!active) return;
      if (actRes.status === "fulfilled") {
        setActivity(actRes.value.items || []);
        setRestrictedReason(actRes.value.restrictedReason ?? null);
      }
      if (nfRes.status === "fulfilled") setNullifierSpent(nfRes.value.spent);
      setLoading(false);
    };
    void load();
    return () => {
      active = false;
    };
  }, [chainId, cleanHex]);

  return (
    <div className="space-y-4">
      <div className="border-b border-[#E5E5E0] pb-3.5 dark:border-[#20242C]">
        <div className="flex flex-wrap items-center gap-2.5">
          <h1 className="text-[19px] font-semibold tracking-tight text-[#111113] dark:text-white">
            Caller Tag (tag32)
          </h1>
          <PrivacyBadge kind="scoped" />
          {nullifierSpent === true && (
            <span className="fs-pill-certified">Matched Spent Nullifier</span>
          )}
        </div>
        <div data-pii="true" className="ph-no-capture mt-1.5 text-[13px]">
          <HashText value={`0x${cleanHex}`} full />
        </div>
      </div>

      <div data-pii="true" className="fs-card ph-no-capture overflow-hidden">
        <div className="fs-card-header">
          <span className="text-[13px] font-medium text-[#4B5563] dark:text-[#9CA3AF]">
            Contract-Scoped Activity ({activity.length})
          </span>
          <span className="font-mono text-[11px] text-[#8B949E]">
            fortscan_{chainId}_tag_activity
          </span>
        </div>

        <div className="overflow-x-auto">
          <table className="fs-table">
            <thead>
              <tr>
                <th>Txn Hash</th>
                <th>Contract</th>
                <th>Method / Event</th>
                <th>Age</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              {loading ? (
                <tr>
                  <td colSpan={5} className="py-10 text-center text-[#71717A]">
                    Querying tag32 activity…
                  </td>
                </tr>
              ) : restrictedReason ? (
                <tr>
                  <td colSpan={5} className="py-10 text-center text-[#71717A]">
                    {restrictedReason}
                  </td>
                </tr>
              ) : activity.length === 0 ? (
                <tr>
                  <td colSpan={5} className="py-10 text-center text-[#71717A]">
                    No indexed contract calls recorded for this <code>tag32</code> yet.
                  </td>
                </tr>
              ) : (
                activity.map((item) => {
                  const selName = lookupSelectorName(item.selector);
                  return (
                    <tr key={`${item.tx_order}-${item.tx_hash}`}>
                      <td>
                        <HashText value={`0x${item.tx_hash}`} to={`/tx/${item.tx_hash}`} />
                      </td>
                      <td>
                        <HashText
                          value={item.contract_address}
                          to={`/contract/${item.contract_address}`}
                        />
                      </td>
                      <td>
                        <span className="fs-pill-scoped font-mono">
                          {selName
                            ? selName.split("(")[0]
                            : item.event_kind || item.selector || "call"}
                        </span>
                      </td>
                      <td className="whitespace-nowrap tabular-nums text-[#71717A] dark:text-[#8B949E]">
                        <RelativeTime timestampMs={item.timestamp_ms} />
                      </td>
                      <td>
                        {item.success ? (
                          <span className="text-[12px] font-medium text-[#198754] dark:text-[#56D39A]">
                            Success
                          </span>
                        ) : (
                          <span className="text-[12px] font-medium text-[#DC2626] dark:text-[#F87171]">
                            Reverted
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
