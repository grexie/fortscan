import React, { useEffect, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import { ArrowRight, Loader2, Search, X } from "lucide-react";
import { fortscanApi } from "../api/client";
import type { UniversalSearchHit } from "../api/types";
import { useApp } from "../context/AppContext";

export const UniversalSearch: React.FC<{
  variant?: "hero" | "header";
  placeholder?: string;
}> = ({
  variant = "hero",
  placeholder = "Search by Block Height, Tx Hash, fort1... Contract, Token Name, Note Commitment, Nullifier, or tag32...",
}) => {
  const { chainId } = useApp();
  const navigate = useNavigate();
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
        setHits(res);
        setOpen(true);
      } finally {
        setLoading(false);
      }
    }, 180);
    return () => clearTimeout(timer);
  }, [query, chainId]);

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
      const res = await fortscanApi.universalSearch(chainId, trimmed);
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
            ? "flex items-center gap-2 rounded-xl border border-slate-200/90 bg-white p-1.5 shadow-sm focus-within:border-brand-500 focus-within:ring-2 focus-within:ring-brand-500/20 dark:border-slate-700/80 dark:bg-[#0f162a]"
            : "flex items-center gap-1.5 rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-1.5 text-xs focus-within:border-brand-500 focus-within:bg-white focus-within:ring-2 focus-within:ring-brand-500/20 dark:border-slate-700/80 dark:bg-[#0d1324] dark:focus-within:bg-[#11172a]"
        }
      >
        <Search className={`${isHero ? "ml-2.5 h-4 w-4" : "h-3.5 w-3.5"} shrink-0 text-slate-400`} />
        <input
          type="text"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          onFocus={() => hits.length > 0 && setOpen(true)}
          placeholder={isHero ? placeholder : "Search block, tx, fort1..., token, tag32..."}
          aria-label="Universal Search"
          className={`w-full bg-transparent text-slate-900 placeholder:text-slate-400 focus:outline-none dark:text-slate-100 dark:placeholder:text-slate-500 ${
            isHero ? "py-1.5 text-sm" : "text-xs"
          }`}
        />
        {loading && <Loader2 className="h-4 w-4 shrink-0 animate-spin text-brand-500" />}
        {query && !loading && (
          <button
            type="button"
            onClick={() => {
              setQuery("");
              setHits([]);
              setOpen(false);
            }}
            className="rounded p-1 text-slate-400 hover:text-slate-600 dark:hover:text-slate-200"
          >
            <X className="h-3.5 w-3.5" />
          </button>
        )}
        {isHero && (
          <button type="submit" className="fs-btn-primary shrink-0 px-4 py-2 text-xs">
            Search
          </button>
        )}
      </form>

      {open && (
        <div className="absolute left-0 right-0 top-full z-50 mt-1.5 overflow-hidden rounded-xl border border-slate-200 bg-white shadow-xl dark:border-slate-700/80 dark:bg-[#11172a]">
          {hits.length === 0 ? (
            <div className="px-4 py-4 text-center text-xs text-slate-500 dark:text-slate-400">
              No direct match found for <span className="font-mono text-slate-700 dark:text-slate-200">{query}</span>.
            </div>
          ) : (
            <ul className="divide-y divide-slate-100 dark:divide-slate-800/80">
              {hits.map((hit) => (
                <li key={`${hit.kind}:${hit.id}`}>
                  <button
                    type="button"
                    onClick={() => {
                      setOpen(false);
                      setQuery("");
                      navigate(hit.route);
                    }}
                    className="flex w-full items-center justify-between gap-3 px-4 py-2.5 text-left transition hover:bg-slate-50 dark:hover:bg-slate-800/60"
                  >
                    <div className="min-w-0">
                      <div className="flex items-center gap-2">
                        {hit.badge && (
                          <span className="rounded bg-brand-50 px-1.5 py-0.5 text-[10px] font-bold uppercase tracking-wide text-brand-700 dark:bg-brand-500/15 dark:text-brand-300">
                            {hit.badge}
                          </span>
                        )}
                        <span className="truncate font-mono text-xs font-medium text-slate-900 dark:text-slate-100">
                          {hit.title}
                        </span>
                      </div>
                      {hit.subtitle && (
                        <div className="mt-0.5 truncate text-[11px] text-slate-500 dark:text-slate-400">
                          {hit.subtitle}
                        </div>
                      )}
                    </div>
                    <ArrowRight className="h-3.5 w-3.5 shrink-0 text-slate-400" />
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
