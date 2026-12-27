import React, { useState } from 'react';
import { Check, Download, Film, Layers } from 'lucide-react';
import { useTheme } from '../context/ThemeContext';
import { useI18n } from '../i18n/translations';
import {
  ArchimateModelSpec,
  exportArchimateModel,
  exportContainerSvg,
  exportSvgElement,
} from '../utils/diagramExporters';
import { encodeAnimatedGif } from '../lib/gifEncoder';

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

  const [savedFormat, setSavedFormat] = useState<'svg' | 'gif' | 'archimate' | null>(null);
  const [encodingGif, setEncodingGif] = useState<boolean>(false);

  const flashSaved = (fmt: 'svg' | 'gif' | 'archimate') => {
    setSavedFormat(fmt);
    window.setTimeout(() => {
      setSavedFormat((prev) => (prev === fmt ? null : prev));
    }, 1800);
  };

  const resolveActiveSvg = (): SVGSVGElement | null => {
    if (svgRef?.current) return svgRef.current;
    if (containerRef?.current) {
      return containerRef.current.querySelector('svg');
    }
    return null;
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

  const handleGifExport = async () => {
    const svgEl = resolveActiveSvg();
    if (!svgEl || encodingGif) return;
    setEncodingGif(true);
    try {
      const cloned = svgEl.cloneNode(true) as SVGSVGElement;
      cloned.setAttribute('xmlns', 'http://www.w3.org/2000/svg');
      const vb = svgEl.viewBox?.baseVal;
      const width = 640;
      const aspect = vb && vb.width > 0 && vb.height > 0 ? vb.height / vb.width : 0.56;
      const height = Math.max(240, Math.min(480, Math.round(width * aspect)));
      cloned.setAttribute('width', String(width));
      cloned.setAttribute('height', String(height));

      const serialized = new XMLSerializer().serializeToString(cloned);
      const svgBlob = new Blob([serialized], { type: 'image/svg+xml;charset=utf-8' });
      const svgUrl = URL.createObjectURL(svgBlob);

      const img = await new Promise<HTMLImageElement>((resolve, reject) => {
        const image = new Image();
        image.onload = () => resolve(image);
        image.onerror = reject;
        image.src = svgUrl;
      });

      const canvas = document.createElement('canvas');
      canvas.width = width;
      canvas.height = height;
      const ctx = canvas.getContext('2d');
      if (!ctx) {
        URL.revokeObjectURL(svgUrl);
        return;
      }

      const frames: ImageData[] = [];
      const totalFrames = 10;
      for (let i = 0; i < totalFrames; i++) {
        ctx.fillStyle = svgBackground;
        ctx.fillRect(0, 0, width, height);
        ctx.drawImage(img, 0, 0, width, height);

        // Animated telemetry scan beam & corner frame marker for GIF89a presentation playback
        const sweepX = Math.round(((i + 0.5) / totalFrames) * width);
        const grad = ctx.createLinearGradient(sweepX - 24, 0, sweepX + 24, 0);
        grad.addColorStop(0, 'rgba(34,211,238,0)');
        grad.addColorStop(0.5, 'rgba(34,211,238,0.14)');
        grad.addColorStop(1, 'rgba(34,211,238,0)');
        ctx.fillStyle = grad;
        ctx.fillRect(sweepX - 24, 0, 48, height);

        ctx.fillStyle = 'rgba(2,6,23,0.78)';
        ctx.fillRect(width - 134, height - 22, 126, 16);
        ctx.fillStyle = '#22d3ee';
        ctx.font = '10px monospace';
        ctx.fillText(`AEGISCORE · F${String(i + 1).padStart(2, '0')}/${totalFrames}`, width - 128, height - 10);

        frames.push(ctx.getImageData(0, 0, width, height));
      }

      URL.revokeObjectURL(svgUrl);
      const gifBlob = encodeAnimatedGif(frames, 14);
      const gifUrl = URL.createObjectURL(gifBlob);
      const a = document.createElement('a');
      a.href = gifUrl;
      a.download = `${filenameBase}.gif`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      window.setTimeout(() => URL.revokeObjectURL(gifUrl), 1000);
      flashSaved('gif');
    } catch {
      // Fall back gracefully if browser blocks SVG rasterization
    } finally {
      setEncodingGif(false);
    }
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

  const gifButtonStyle = isSocLight
    ? 'bg-cyan-50 hover:bg-cyan-100 border-cyan-300 text-cyan-800'
    : 'bg-cyan-950/60 hover:bg-cyan-900/70 border-cyan-700/80 text-cyan-200';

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

      <button
        type="button"
        data-testid={`${testIdPrefix}-gif-btn`}
        disabled={encodingGif}
        onClick={() => void handleGifExport()}
        className={`inline-flex items-center rounded-md border font-semibold whitespace-nowrap transition-colors cursor-pointer disabled:opacity-50 ${sizeClasses} ${gifButtonStyle}`}
        title={
          isFr
            ? 'Générer et télécharger une animation GIF89a en boucle (.gif)'
            : 'Render and download a looping animated GIF89a presentation asset (.gif)'
        }
      >
        {savedFormat === 'gif' ? (
          <Check className={`${iconClasses} text-emerald-400`} />
        ) : (
          <Film className={`${iconClasses} text-cyan-400`} />
        )}
        <span>{encodingGif ? 'GIF…' : savedFormat === 'gif' ? 'GIF ✓' : 'GIF89a'}</span>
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
