import React, { useEffect, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import { ArrowRight, ChevronDown, Loader2, Search, X } from "lucide-react";
import { fortscanApi } from "../api/client";
import type { UniversalSearchHit } from "../api/types";
import { useApp } from "../context/AppContext";

type SearchFilter = "all" | "blocks" | "txs" | "contracts" | "tags";

export const UniversalSearch: React.FC<{
  variant?: "hero" | "header";
  placeholder?: string;
}> = ({
  variant = "hero",
  placeholder = "Search by Address / Txn Hash / Block / Token / tag32 / Commitment",
}) => {
  const { chainId } = useApp();
  const navigate = useNavigate();
  const [filter, setFilter] = useState<SearchFilter>("all");
  const [query, setQuery] = useState("");
  const [hits, setHits] = useState<UniversalSearchHit[]>([]);
  const [open, setOpen] = useState(false);
  const [loading, setLoading] = useState(false);
  const wrapRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const onDocClick = (e: MouseEvent) => {
      if (wrapRef.current && !wrapRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    };
    document.addEventListener("mousedown", onDocClick);
    return () => document.removeEventListener("mousedown", onDocClick);
  }, []);

  const applyFilter = (items: UniversalSearchHit[]) => {
    if (filter === "all") return items;
    if (filter === "blocks") return items.filter((h) => h.kind === "block");
    if (filter === "txs")
      return items.filter(
        (h) => h.kind === "tx" || h.kind === "commitment" || h.kind === "nullifier"
      );
    if (filter === "contracts") return items.filter((h) => h.kind === "contract");
    if (filter === "tags") return items.filter((h) => h.kind === "tag32");
    return items;
  };

  useEffect(() => {
    const trimmed = query.trim();
    if (!trimmed) {
      setHits([]);
      setOpen(false);
      return;
    }
    const timer = window.setTimeout(async () => {
      setLoading(true);
      try {
        const res = await fortscanApi.universalSearch(chainId, trimmed);
        setHits(applyFilter(res));
        setOpen(true);
      } finally {
        setLoading(false);
      }
    }, 180);
    return () => clearTimeout(timer);
  }, [query, chainId, filter]);

  const goToFirst = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = query.trim();
    if (!trimmed) return;
    if (hits.length > 0) {
      setOpen(false);
      setQuery("");
      navigate(hits[0].route);
      return;
    }
    setLoading(true);
    try {
      const res = applyFilter(await fortscanApi.universalSearch(chainId, trimmed));
      if (res.length > 0) {
        setOpen(false);
        setQuery("");
        navigate(res[0].route);
      } else {
        setHits([]);
        setOpen(true);
      }
    } finally {
      setLoading(false);
    }
  };

  const isHero = variant === "hero";

  return (
    <div ref={wrapRef} className="relative w-full">
      <form
        onSubmit={goToFirst}
        className={
          isHero
            ? "flex h-[46px] items-center rounded-lg border border-[#D5DAE0] bg-white p-1 shadow-sm focus-within:border-[#0784C3] focus-within:ring-2 focus-within:ring-[#0784C3]/20 dark:border-[#2B303B] dark:bg-[#13161C]"
            : "flex h-[34px] items-center gap-1.5 rounded-md border border-[#E2E5EA] bg-[#F8F9FA] px-2.5 text-[12px] focus-within:border-[#0784C3] focus-within:bg-white dark:border-[#282D37] dark:bg-[#0D0F14] dark:focus-within:bg-[#13161C]"
        }
      >
        {isHero && (
          <div className="relative hidden h-full items-center border-r border-[#E5E7EB] sm:flex dark:border-[#262B35]">
            <select
              aria-label="Search filter"
              value={filter}
              onChange={(e) => setFilter(e.target.value as SearchFilter)}
              className="h-full cursor-pointer appearance-none bg-transparent pl-3 pr-7 text-[13px] font-medium text-[#374151] focus:outline-none dark:text-[#C9D1D9]"
            >
              <option value="all" className="dark:bg-[#13161C]">All Filters</option>
              <option value="contracts" className="dark:bg-[#13161C]">Contracts &amp; Tokens</option>
              <option value="txs" className="dark:bg-[#13161C]">Txns / Notes</option>
              <option value="blocks" className="dark:bg-[#13161C]">Blocks</option>
              <option value="tags" className="dark:bg-[#13161C]">tag32</option>
            </select>
            <ChevronDown className="pointer-events-none absolute right-2 h-3.5 w-3.5 text-[#6C757D] dark:text-[#8B949E]" />
          </div>
        )}

        {!isHero && <Search className="h-3.5 w-3.5 shrink-0 text-[#9CA3AF]" />}

        <input
          type="text"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          onFocus={() => hits.length > 0 && setOpen(true)}
          placeholder={isHero ? placeholder : "Search by Address / Txn Hash / Block / Token"}
          aria-label="Universal Search"
          className={`w-full bg-transparent text-[#111827] placeholder:text-[#8B949E] focus:outline-none dark:text-[#EAECEF] dark:placeholder:text-[#6E7681] ${
            isHero ? "px-3 text-[13.5px]" : "text-[12px]"
          }`}
        />

        {loading && <Loader2 className="mr-1.5 h-3.5 w-3.5 shrink-0 animate-spin text-[#0784C3]" />}

        {query && !loading && (
          <button
            type="button"
            onClick={() => {
              setQuery("");
              setHits([]);
              setOpen(false);
            }}
            className="mr-1 rounded p-1 text-[#9CA3AF] hover:text-[#374151] dark:hover:text-[#D1D5DB]"
          >
            <X className="h-3.5 w-3.5" />
          </button>
        )}

        {isHero && (
          <button
            type="submit"
            aria-label="Search"
            className="flex h-[36px] w-[38px] shrink-0 items-center justify-center rounded-md bg-[#0784C3] text-white transition-colors hover:bg-[#066DA3]"
          >
            <Search className="h-4 w-4" />
          </button>
        )}
      </form>

      {open && (
        <div className="absolute left-0 right-0 top-full z-50 mt-1.5 overflow-hidden rounded-lg border border-[#E5E7EB] bg-white shadow-lg dark:border-[#282D37] dark:bg-[#13161C]">
          {hits.length === 0 ? (
            <div className="px-4 py-4 text-center text-[12px] text-[#6C757D] dark:text-[#8B949E]">
              No matching records found for{" "}
              <span className="font-mono text-[#111827] dark:text-[#EAECEF]">{query}</span>.
            </div>
          ) : (
            <ul className="divide-y divide-[#F0F1F3] dark:divide-[#1F232C]">
              {hits.map((hit) => (
                <li key={`${hit.kind}:${hit.id}`}>
                  <button
                    type="button"
                    onClick={() => {
                      setOpen(false);
                      setQuery("");
                      navigate(hit.route);
                    }}
                    className="flex w-full items-center justify-between gap-3 px-3.5 py-2.5 text-left transition-colors hover:bg-[#F8F9FA] dark:hover:bg-[#1B1F27]"
                  >
                    <div className="min-w-0">
                      <div className="flex items-center gap-2">
                        {hit.badge && (
                          <span className="rounded border border-[#E5E7EB] bg-[#F3F4F6] px-1.5 py-0.5 text-[10px] font-semibold uppercase text-[#4B5563] dark:border-[#2C313C] dark:bg-[#1F242E] dark:text-[#9CA3AF]">
                            {hit.badge}
                          </span>
                        )}
                        <span className="truncate font-mono text-[12.5px] font-medium text-[#111827] dark:text-[#EAECEF]">
                          {hit.title}
                        </span>
                      </div>
                      {hit.subtitle && (
                        <div className="mt-0.5 truncate text-[11px] text-[#6C757D] dark:text-[#8B949E]">
                          {hit.subtitle}
                        </div>
                      )}
                    </div>
                    <ArrowRight className="h-3.5 w-3.5 shrink-0 text-[#9CA3AF]" />
                  </button>
                </li>
              ))}
            </ul>
          )}
        </div>
      )}
    </div>
  );
};
