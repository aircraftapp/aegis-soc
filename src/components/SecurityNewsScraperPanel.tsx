import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Newspaper,
  RefreshCw,
  ExternalLink,
  ShieldAlert,
  AlertTriangle,
  Cpu,
  Radio,
  Search,
} from 'lucide-react';

export interface ScrapedSecurityNewsItem {
  id: string;
  source: string;
  title: string;
  summary: string;
  link: string;
  publishedAt: string;
  extractedCves: string[];
  classification: 'ZERO_DAY' | 'CRITICAL_CVE' | 'IOT_OT_ADVISORY' | 'THREAT_NEWS';
  affectedDomains: string[];
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM';
  isLiveScraped: boolean;
}

interface NewsScrapeResponse {
  fetchedAt: string;
  liveSourcesCount: number;
  sourcesStatus: { name: string; status: 'live' | 'fallback'; itemCount: number }[];
  items: ScrapedSecurityNewsItem[];
}

interface SecurityNewsScraperPanelProps {
  onNewItemsScraped?: (items: ScrapedSecurityNewsItem[]) => void;
}

export const SecurityNewsScraperPanel: React.FC<SecurityNewsScraperPanelProps> = ({
  onNewItemsScraped,
}) => {
  const [loading, setLoading] = useState(true);
  const [scraping, setScraping] = useState(false);
  const [data, setData] = useState<NewsScrapeResponse | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [categoryFilter, setCategoryFilter] = useState<
    'ALL' | 'ZERO_DAY' | 'CRITICAL_CVE' | 'IOT_OT_ADVISORY' | 'CERT_FR'
  >('ALL');
  const [searchQuery, setSearchQuery] = useState('');

  const fetchScrapedNews = useCallback(
    async (forceRefresh = false) => {
      if (forceRefresh) setScraping(true);
      else setLoading(true);
      setErrorMsg(null);
      try {
        const res = await fetch(
          `/api/live-security/news-scrape${forceRefresh ? '?refresh=1' : ''}`
        );
        if (!res.ok) {
          throw new Error('Unable to refresh external security news feeds.');
        }
        const json: NewsScrapeResponse = await res.json();
        setData(json);
        onNewItemsScraped?.(json.items || []);
      } catch (err) {
        setErrorMsg(
          err instanceof Error ? err.message : 'Unable to reach live news scraper service.'
        );
      } finally {
        setLoading(false);
        setScraping(false);
      }
    },
    [onNewItemsScraped]
  );

  useEffect(() => {
    void fetchScrapedNews(false);
  }, [fetchScrapedNews]);

  const items = data?.items || [];

  const counts = useMemo(
    () => ({
      all: items.length,
      zeroDay: items.filter((i) => i.classification === 'ZERO_DAY').length,
      cve: items.filter((i) => i.extractedCves.length > 0 || i.classification === 'CRITICAL_CVE')
        .length,
      iot: items.filter(
        (i) =>
          i.classification === 'IOT_OT_ADVISORY' ||
          i.affectedDomains.some((d) => d.toLowerCase().includes('iot'))
      ).length,
      certFr: items.filter((i) => i.source.includes('CERT-FR')).length,
    }),
    [items]
  );

  const filteredItems = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return items.filter((item) => {
      if (categoryFilter === 'ZERO_DAY' && item.classification !== 'ZERO_DAY') return false;
      if (
        categoryFilter === 'CRITICAL_CVE' &&
        item.classification !== 'CRITICAL_CVE' &&
        item.extractedCves.length === 0
      ) {
        return false;
      }
      if (
        categoryFilter === 'IOT_OT_ADVISORY' &&
        item.classification !== 'IOT_OT_ADVISORY' &&
        !item.affectedDomains.some((d) => d.toLowerCase().includes('iot'))
      ) {
        return false;
      }
      if (categoryFilter === 'CERT_FR' && !item.source.includes('CERT-FR')) return false;
      if (!q) return true;
      return (
        item.title.toLowerCase().includes(q) ||
        item.summary.toLowerCase().includes(q) ||
        item.source.toLowerCase().includes(q) ||
        item.extractedCves.some((c) => c.toLowerCase().includes(q)) ||
        item.affectedDomains.some((d) => d.toLowerCase().includes(q))
      );
    });
  }, [items, categoryFilter, searchQuery]);

  return (
    <section className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 pb-4 border-b border-slate-800">
        <div className="space-y-0.5">
          <div className="text-[11px] font-mono text-slate-400">
            CISA Advisories &amp; ICS · ANSSI CERT-FR · The Hacker News · BleepingComputer · Auto CVE &amp; Zero-Day Extraction
          </div>
          <h2 className="text-base font-bold text-slate-100 flex items-center gap-2">
            <Newspaper className="w-5 h-5 text-cyan-400 shrink-0" />
            <span>Live Security News &amp; Zero-Day / CVE / IoT Feed Scraper</span>
          </h2>
          <p className="text-xs text-slate-400 max-w-3xl">
            Continuously scrapes authoritative cybersecurity news and government advisory RSS feeds to extract newly disclosed zero-days, CVEs, and IoT/OT/ICS firmware vulnerabilities in real time.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          {data?.fetchedAt && (
            <span className="text-[11px] font-mono text-slate-400 tabular-nums">
              Synced {data.fetchedAt.slice(11, 19)} UTC
            </span>
          )}
          <button
            type="button"
            disabled={loading || scraping}
            onClick={() => void fetchScrapedNews(true)}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-cyan-400 hover:bg-cyan-300 disabled:opacity-60 text-slate-950 text-xs font-semibold transition-colors whitespace-nowrap cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading || scraping ? 'animate-spin' : ''}`} />
            <span>{scraping ? 'Scraping Feeds...' : 'Scrape Live Feeds'}</span>
          </button>
        </div>
      </div>

      {/* Source Health Strip (Unboxed Clean Metadata) */}
      {data && (
        <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-slate-400 bg-slate-950 border border-slate-800 rounded-lg px-3.5 py-2.5">
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
            <span className="text-slate-200 font-semibold flex items-center gap-1.5">
              <Radio className="w-3.5 h-3.5 text-cyan-400" />
              <span>Feed Sources:</span>
            </span>
            {data.sourcesStatus.map((src, idx) => (
              <span key={src.name} className="inline-flex items-center gap-1.5">
                {idx > 0 && <span className="text-slate-600" aria-hidden="true">·</span>}
                <span className="text-slate-300">{src.name}</span>
                <span className={src.status === 'live' ? 'text-emerald-400' : 'text-amber-300'}>
                  ({src.status === 'live' ? `Live · ${src.itemCount}` : 'Snapshot'})
                </span>
              </span>
            ))}
          </div>
          <span className="tabular-nums text-cyan-300">
            {items.reduce((acc, i) => acc + i.extractedCves.length, 0)} CVEs extracted
          </span>
        </div>
      )}

      {errorMsg && (
        <div className="p-3 rounded-lg bg-rose-950/40 border border-rose-800 text-xs text-rose-200">
          {errorMsg}
        </div>
      )}

      {/* Filter Tabs & Search */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-1 p-1 bg-slate-950 border border-slate-800 rounded-lg text-xs font-mono">
          {(
            [
              { id: 'ALL', label: `All (${counts.all})` },
              { id: 'ZERO_DAY', label: `Zero-Days (${counts.zeroDay})` },
              { id: 'CRITICAL_CVE', label: `CVEs (${counts.cve})` },
              { id: 'IOT_OT_ADVISORY', label: `IoT & OT/ICS (${counts.iot})` },
              { id: 'CERT_FR', label: `ANSSI CERT-FR (${counts.certFr})` },
            ] as const
          ).map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() => setCategoryFilter(tab.id)}
              className={`px-2.5 py-1.5 rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                categoryFilter === tab.id
                  ? 'bg-slate-800 text-cyan-300 font-semibold'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>

        <div className="relative min-w-[240px]">
          <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Filter CVE ID, IoT, vendor, or keyword..."
            className="w-full bg-slate-950 border border-slate-800 rounded-lg pl-9 pr-3 py-1.5 text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
          />
        </div>
      </div>

      {/* Scraped Vulnerability & News Feed List */}
      <div className="border border-slate-800 rounded-lg bg-slate-950 divide-y divide-slate-800/80 max-h-[420px] overflow-y-auto">
        {loading ? (
          <div className="p-6 text-center text-xs font-mono text-slate-400">
            Scraping live CISA, ANSSI CERT-FR, The Hacker News &amp; BleepingComputer feeds...
          </div>
        ) : filteredItems.length === 0 ? (
          <div className="p-6 text-center text-xs text-slate-400">
            No scraped advisories match the active filter.
          </div>
        ) : (
          filteredItems.map((item) => (
            <article key={item.id} className="p-4 hover:bg-slate-900/60 transition-colors space-y-1.5">
              <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono">
                <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5">
                  {item.classification === 'ZERO_DAY' ? (
                    <span className="inline-flex items-center gap-1 text-rose-400 font-bold">
                      <ShieldAlert className="w-3.5 h-3.5 shrink-0" />
                      <span>Zero-Day</span>
                    </span>
                  ) : item.classification === 'IOT_OT_ADVISORY' ? (
                    <span className="inline-flex items-center gap-1 text-amber-300 font-semibold">
                      <Cpu className="w-3.5 h-3.5 shrink-0" />
                      <span>IoT / OT Advisory</span>
                    </span>
                  ) : item.classification === 'CRITICAL_CVE' ? (
                    <span className="inline-flex items-center gap-1 text-rose-300 font-semibold">
                      <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                      <span>CVE Update</span>
                    </span>
                  ) : (
                    <span className="text-cyan-300 font-medium">Security Intel</span>
                  )}
                  <span className="text-slate-600" aria-hidden="true">·</span>
                  <span className="text-slate-300">{item.source}</span>
                  <span className="text-slate-600" aria-hidden="true">·</span>
                  <span className="text-slate-400 tabular-nums">
                    {item.publishedAt.slice(0, 16).replace('T', ' ')} UTC
                  </span>
                  {item.extractedCves.length > 0 && (
                    <>
                      <span className="text-slate-600" aria-hidden="true">·</span>
                      <span className="text-rose-400 font-bold">
                        {item.extractedCves.join(', ')}
                      </span>
                    </>
                  )}
                </div>

                <a
                  href={item.link}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-1 text-cyan-400 hover:text-cyan-300 whitespace-nowrap shrink-0"
                >
                  <span>Source</span>
                  <ExternalLink className="w-3 h-3" />
                </a>
              </div>

              <h3 className="text-xs sm:text-sm font-semibold text-slate-100 leading-snug">
                {item.title}
              </h3>

              <p className="text-xs text-slate-400 leading-relaxed">
                {item.summary}
              </p>

              <div className="text-[11px] font-mono text-slate-500 flex flex-wrap items-center gap-x-2 gap-y-0.5 pt-0.5">
                <span>Protected Surface:</span>
                <span className="text-slate-300">{item.affectedDomains.join(' · ')}</span>
                <span aria-hidden="true">·</span>
                <span
                  className={
                    item.severity === 'CRITICAL'
                      ? 'text-rose-400 font-semibold'
                      : item.severity === 'HIGH'
                        ? 'text-amber-300'
                        : 'text-slate-400'
                  }
                >
                  {item.severity}
                </span>
              </div>
            </article>
          ))
        )}
      </div>
    </section>
  );
};
