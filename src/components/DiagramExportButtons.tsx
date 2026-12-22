import React, { useState } from 'react';
import { Check, Download, Layers } from 'lucide-react';
import { useTheme } from '../context/ThemeContext';
import { useI18n } from '../i18n/translations';
import {
  ArchimateModelSpec,
  exportArchimateModel,
  exportContainerSvg,
  exportSvgElement,
} from '../utils/diagramExporters';

interface DiagramExportButtonsProps {
  /** Direct ref to an <svg> element */
  svgRef?: React.RefObject<SVGSVGElement | null>;
  /** Alternatively, a container ref (e.g. wrapping a Recharts ResponsiveContainer) */
  containerRef?: React.RefObject<HTMLElement | null>;
  /** File name stem without extension */
  filenameBase: string;
  /** Optional ArchiMate 3.1 Open Exchange model builder (called lazily on click) */
  getArchimateModel?: () => ArchimateModelSpec;
  /** Optional SVG standalone backdrop fill */
  svgBackground?: string;
  /** Optional embedded <title> inside the exported SVG */
  svgTitle?: string;
  /** Compact size for tight card headers */
  compact?: boolean;
  /** Optional test ID prefix */
  testIdPrefix?: string;
}

export const DiagramExportButtons: React.FC<DiagramExportButtonsProps> = ({
  svgRef,
  containerRef,
  filenameBase,
  getArchimateModel,
  svgBackground = '#020617',
  svgTitle,
  compact = false,
  testIdPrefix = 'diagram-export',
}) => {
  const { isSocLight } = useTheme();
  const { lang } = useI18n();
  const isFr = lang === 'fr';

  const [savedFormat, setSavedFormat] = useState<'svg' | 'archimate' | null>(null);

  const flashSaved = (fmt: 'svg' | 'archimate') => {
    setSavedFormat(fmt);
    window.setTimeout(() => {
      setSavedFormat((prev) => (prev === fmt ? null : prev));
    }, 1800);
  };

  const handleSvgExport = () => {
    const ok = svgRef?.current
      ? exportSvgElement(svgRef.current, filenameBase, {
          backgroundColor: svgBackground,
          title: svgTitle,
        })
      : exportContainerSvg(containerRef?.current ?? null, filenameBase, {
          backgroundColor: svgBackground,
          title: svgTitle,
        });
    if (ok) flashSaved('svg');
  };

  const handleArchimateExport = () => {
    if (!getArchimateModel) return;
    const spec = getArchimateModel();
    const ok = exportArchimateModel(spec, filenameBase);
    if (ok) flashSaved('archimate');
  };

  const sizeClasses = compact
    ? 'px-2 py-0.5 text-[10px] gap-1'
    : 'px-2.5 py-1 text-[10.5px] gap-1.5';

  const iconClasses = compact ? 'w-3 h-3 shrink-0' : 'w-3.5 h-3.5 shrink-0';

  const svgButtonStyle = isSocLight
    ? 'bg-white hover:bg-slate-100 border-slate-300 text-slate-700'
    : 'bg-slate-950/90 hover:bg-slate-800 border-slate-700/90 text-slate-200';

  const archiButtonStyle = isSocLight
    ? 'bg-indigo-50 hover:bg-indigo-100 border-indigo-300 text-indigo-800'
    : 'bg-indigo-950/60 hover:bg-indigo-900/70 border-indigo-500/50 text-indigo-200';

  return (
    <div
      className="inline-flex items-center gap-1.5 font-mono shrink-0"
      data-testid={`${testIdPrefix}-controls`}
    >
      <button
        type="button"
        data-testid={`${testIdPrefix}-svg-btn`}
        onClick={handleSvgExport}
        className={`inline-flex items-center rounded-md border font-semibold whitespace-nowrap transition-colors cursor-pointer ${sizeClasses} ${svgButtonStyle}`}
        title={
          isFr
            ? 'Exporter ce schéma en fichier vectoriel SVG autonome (.svg)'
            : 'Export this diagram as a standalone vector SVG file (.svg)'
        }
      >
        {savedFormat === 'svg' ? (
          <Check className={`${iconClasses} text-emerald-400`} />
        ) : (
          <Download className={`${iconClasses} text-cyan-400`} />
        )}
        <span>{savedFormat === 'svg' ? 'SVG ✓' : 'SVG'}</span>
      </button>

      {getArchimateModel && (
        <button
          type="button"
          data-testid={`${testIdPrefix}-archimate-btn`}
          onClick={handleArchimateExport}
          className={`inline-flex items-center rounded-md border font-semibold whitespace-nowrap transition-colors cursor-pointer ${sizeClasses} ${archiButtonStyle}`}
          title={
            isFr
              ? 'Exporter en modèle Open Group ArchiMate 3.1 Open Exchange XML (.archimate.xml) pour Archi, Sparx EA, BiZZdesign ou ARIS'
              : 'Export as Open Group ArchiMate 3.1 Open Exchange XML (.archimate.xml) for Archi, Sparx EA, BiZZdesign, or ARIS'
          }
        >
          {savedFormat === 'archimate' ? (
            <Check className={`${iconClasses} text-emerald-400`} />
          ) : (
            <Layers className={`${iconClasses} text-indigo-400`} />
          )}
          <span>{savedFormat === 'archimate' ? 'ArchiMate ✓' : 'ArchiMate'}</span>
        </button>
      )}
    </div>
  );
};
