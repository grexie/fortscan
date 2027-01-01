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
  placeholder = "Search by address, transaction hash, block, token, tag40 (ft1...), or commitment",
}) => {
  const { chainId, netPath } = useApp();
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
      navigate(netPath(hits[0].route));
      return;
    }
    setLoading(true);
    try {
      const res = applyFilter(await fortscanApi.universalSearch(chainId, trimmed));
      if (res.length > 0) {
        setOpen(false);
        setQuery("");
        navigate(netPath(res[0].route));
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
            ? "flex h-[46px] items-center rounded-lg border border-[#D4D4CE] bg-white p-1 focus-within:border-[#111113] dark:border-[#2E323D] dark:bg-[#15171C] dark:focus-within:border-[#A1A1AA]"
            : "flex h-[34px] items-center gap-1.5 rounded-lg border border-[#D4D4CE] bg-[#F7F7F5] px-2.5 text-[12px] focus-within:border-[#111113] focus-within:bg-white dark:border-[#2E323D] dark:bg-[#15171C]"
        }
      >
        {isHero && (
          <div className="relative hidden h-full items-center border-r border-[#E5E5E0] sm:flex dark:border-[#262932]">
            <select
              aria-label="Search filter"
              value={filter}
              onChange={(e) => setFilter(e.target.value as SearchFilter)}
              className="h-full cursor-pointer appearance-none bg-transparent pl-3 pr-7 text-[13px] font-medium text-[#52525B] focus:outline-none dark:text-[#D4D4D8]"
            >
              <option value="all" className="dark:bg-[#15171C]">All filters</option>
              <option value="contracts" className="dark:bg-[#15171C]">Contracts</option>
              <option value="txs" className="dark:bg-[#15171C]">Transactions</option>
              <option value="blocks" className="dark:bg-[#15171C]">Blocks</option>
              <option value="tags" className="dark:bg-[#15171C]">tag40 / tag32</option>
            </select>
            <ChevronDown className="pointer-events-none absolute right-2 h-3.5 w-3.5 text-[#71717A]" />
          </div>
        )}

        {!isHero && <Search className="h-3.5 w-3.5 shrink-0 text-[#71717A]" />}

        <input
          type="text"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          onFocus={() => hits.length > 0 && setOpen(true)}
          placeholder={isHero ? placeholder : "Search address, tx, block"}
          aria-label="Universal Search"
          className={`w-full bg-transparent text-[#111113] placeholder:text-[#A1A1AA] focus:outline-none dark:text-[#F4F4F5] dark:placeholder:text-[#71717A] ${
            isHero ? "px-3 text-[13.5px]" : "text-[12px]"
          }`}
        />

        {loading && <Loader2 className="mr-1.5 h-3.5 w-3.5 shrink-0 animate-spin text-[#4E2A9E]" />}

        {query && !loading && (
          <button
            type="button"
            onClick={() => {
              setQuery("");
              setHits([]);
              setOpen(false);
            }}
            className="mr-1 rounded p-1 text-[#71717A] hover:text-[#111113] dark:hover:text-white"
          >
            <X className="h-3.5 w-3.5" />
          </button>
        )}

        {isHero && (
          <button
            type="submit"
            aria-label="Search"
            className="flex h-[36px] shrink-0 items-center justify-center rounded-md bg-[#111113] px-3.5 text-[12.5px] font-semibold text-white transition-colors hover:bg-[#27272A] dark:bg-[#F4F4F5] dark:text-[#111113] dark:hover:bg-[#E4E4E7]"
          >
            Search
          </button>
        )}
      </form>

      {open && (
        <div className="absolute left-0 right-0 top-full z-50 mt-1.5 overflow-hidden rounded-lg border border-[#E5E5E0] bg-white shadow-sm dark:border-[#262932] dark:bg-[#15171C]">
          {hits.length === 0 ? (
            <div className="px-4 py-4 text-center text-[12px] text-[#71717A]">
              No matching records found for{" "}
              <span className="font-mono text-[#111113] dark:text-[#F4F4F5]">{query}</span>.
            </div>
          ) : (
            <ul className="divide-y divide-[#ECECE7] dark:divide-[#20232B]">
              {hits.map((hit) => (
                <li key={`${hit.kind}:${hit.id}`}>
                  <button
                    type="button"
                    onClick={() => {
                      setOpen(false);
                      setQuery("");
                      navigate(netPath(hit.route));
                    }}
                    className="flex w-full items-center justify-between gap-3 px-3.5 py-2.5 text-left transition-colors hover:bg-[#FAFAF8] dark:hover:bg-[#1C1F27]"
                  >
                    <div className="min-w-0">
                      <div className="flex items-center gap-2">
                        {hit.badge && (
                          <span className="rounded border border-[#E5E5E0] bg-[#F7F7F5] px-1.5 py-0.5 text-[10px] font-semibold uppercase text-[#52525B] dark:border-[#2A2E38] dark:bg-[#1C1F26] dark:text-[#A1A1AA]">
                            {hit.badge}
                          </span>
                        )}
                        <span className="truncate font-mono text-[12.5px] font-medium text-[#111113] dark:text-[#F4F4F5]">
                          {hit.title}
                        </span>
                      </div>
                      {hit.subtitle && (
                        <div className="mt-0.5 truncate text-[11px] text-[#71717A]">
                          {hit.subtitle}
                        </div>
                      )}
                    </div>
                    <ArrowRight className="h-3.5 w-3.5 shrink-0 text-[#A1A1AA]" />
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
