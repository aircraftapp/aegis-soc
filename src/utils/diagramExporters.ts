/**
 * Standards-compliant diagram exporters for:
 *  1. Standalone SVG 1.1 (.svg) — embeds namespaces, viewBox dimensions, and fallback fonts/backdrop
 *  2. Open Group ArchiMate 3.1 Open Exchange Format (.archimate.xml) — includes elements,
 *     relationships, property definitions, and positioned <views><diagrams><view> visual layout
 *     for direct import into Archi, Sparx Enterprise Architect, BiZZdesign, ARIS, and HOPEX.
 */

export type ArchimateElementType =
  | 'Node'
  | 'Device'
  | 'SystemSoftware'
  | 'CommunicationNetwork'
  | 'Path'
  | 'TechnologyService'
  | 'TechnologyFunction'
  | 'Artifact'
  | 'ApplicationComponent'
  | 'ApplicationService'
  | 'ApplicationInterface'
  | 'BusinessActor'
  | 'Requirement'
  | 'Constraint'
  | 'Assessment'
  | 'Grouping';

export type ArchimateRelationshipType =
  | 'Flow'
  | 'Triggering'
  | 'Serving'
  | 'Assignment'
  | 'Realization'
  | 'Association'
  | 'Composition'
  | 'Access'
  | 'Influence';

export interface ArchimateNodeSpec {
  id: string;
  name: string;
  type: ArchimateElementType;
  documentation?: string;
  x: number;
  y: number;
  w: number;
  h: number;
  fillRgb?: [number, number, number];
  lineRgb?: [number, number, number];
  properties?: Record<string, string>;
}

export interface ArchimateRelationSpec {
  id: string;
  type: ArchimateRelationshipType;
  sourceId: string;
  targetId: string;
  name?: string;
  documentation?: string;
}

export interface ArchimateModelSpec {
  modelId: string;
  modelName: string;
  documentation: string;
  viewName: string;
  nodes: ArchimateNodeSpec[];
  relationships: ArchimateRelationSpec[];
}

function escapeXml(raw: string): string {
  return raw
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

function sanitizeFilename(base: string): string {
  return (
    base
      .toLowerCase()
      .replace(/[^a-z0-9_-]+/g, '_')
      .replace(/^_+|_+$/g, '')
      .slice(0, 80) || 'aegiscore_diagram'
  );
}

function triggerBlobDownload(content: string, filename: string, mimeType: string): void {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  document.body.removeChild(anchor);
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/**
 * Serializes a live <svg> element into a standalone, self-contained .svg file.
 */
export function exportSvgElement(
  svgElement: SVGSVGElement | null,
  filenameBase: string,
  options?: {
    backgroundColor?: string;
    title?: string;
  }
): boolean {
  if (!svgElement) return false;

  const clone = svgElement.cloneNode(true) as SVGSVGElement;
  clone.setAttribute('xmlns', 'http://www.w3.org/2000/svg');
  clone.setAttribute('xmlns:xlink', 'http://www.w3.org/1999/xlink');

  const viewBoxAttr = clone.getAttribute('viewBox');
  let vbX = 0;
  let vbY = 0;
  let vbW = 900;
  let vbH = 420;

  if (viewBoxAttr) {
    const parts = viewBoxAttr
      .trim()
      .split(/[\s,]+/)
      .map((n) => Number.parseFloat(n));
    if (parts.length === 4 && parts.every((n) => Number.isFinite(n))) {
      [vbX, vbY, vbW, vbH] = parts;
    }
  } else {
    const rect = svgElement.getBoundingClientRect();
    if (rect.width > 0 && rect.height > 0) {
      vbW = Math.round(rect.width);
      vbH = Math.round(rect.height);
      clone.setAttribute('viewBox', `0 0 ${vbW} ${vbH}`);
    }
  }

  clone.setAttribute('width', String(Math.round(vbW)));
  clone.setAttribute('height', String(Math.round(vbH)));

  const svgNs = 'http://www.w3.org/2000/svg';

  // Optional embedded <style> so standalone SVG viewers render crisp typography & strokes
  const styleEl = document.createElementNS(svgNs, 'style');
  styleEl.textContent = `
    text { font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; }
    .cti-arc-energy-stream { stroke-dasharray: 6 4; }
  `;
  clone.insertBefore(styleEl, clone.firstChild);

  if (options?.title) {
    const titleEl = document.createElementNS(svgNs, 'title');
    titleEl.textContent = options.title;
    clone.insertBefore(titleEl, clone.firstChild);
  }

  if (options?.backgroundColor) {
    const bgRect = document.createElementNS(svgNs, 'rect');
    bgRect.setAttribute('x', String(vbX));
    bgRect.setAttribute('y', String(vbY));
    bgRect.setAttribute('width', String(vbW));
    bgRect.setAttribute('height', String(vbH));
    bgRect.setAttribute('fill', options.backgroundColor);
    // Insert right after <title>/<style> so it sits behind all diagram elements
    const firstGraphic = Array.from(clone.childNodes).find(
      (n) =>
        n.nodeType === Node.ELEMENT_NODE &&
        (n as Element).tagName.toLowerCase() !== 'title' &&
        (n as Element).tagName.toLowerCase() !== 'style' &&
        (n as Element).tagName.toLowerCase() !== 'defs'
    );
    if (firstGraphic) {
      clone.insertBefore(bgRect, firstGraphic);
    } else {
      clone.appendChild(bgRect);
    }
  }

  const serializer = new XMLSerializer();
  const rawSvg = serializer.serializeToString(clone);
  const fullDocument = `<?xml version="1.0" encoding="UTF-8"?>\n${rawSvg}`;

  triggerBlobDownload(
    fullDocument,
    `${sanitizeFilename(filenameBase)}.svg`,
    'image/svg+xml;charset=utf-8'
  );
  return true;
}

/**
 * Finds the largest <svg> inside a container (e.g. a Recharts ResponsiveContainer) and exports it.
 */
export function exportContainerSvg(
  container: HTMLElement | null,
  filenameBase: string,
  options?: {
    backgroundColor?: string;
    title?: string;
  }
): boolean {
  if (!container) return false;
  const svgs = Array.from(container.querySelectorAll('svg')) as SVGSVGElement[];
  if (svgs.length === 0) return false;

  // Pick the primary chart/diagram SVG (largest area) rather than small 14px Lucide icons
  const primary = svgs.reduce((best, candidate) => {
    const bRect = best.getBoundingClientRect();
    const cRect = candidate.getBoundingClientRect();
    return cRect.width * cRect.height > bRect.width * bRect.height ? candidate : best;
  });

  return exportSvgElement(primary, filenameBase, options);
}

/**
 * Generates an Open Group ArchiMate 3.1 Open Exchange Format XML model string.
 */
export function buildArchimateExchangeXml(spec: ArchimateModelSpec): string {
  const nowIso = new Date().toISOString();
  const safeModelId = `id-${sanitizeFilename(spec.modelId)}`;

  // Collect all unique property keys across nodes to register <propertyDefinitions>
  const propKeyToDefId = new Map<string, string>();
  let propCounter = 1;
  for (const node of spec.nodes) {
    if (!node.properties) continue;
    for (const key of Object.keys(node.properties)) {
      if (!propKeyToDefId.has(key)) {
        propKeyToDefId.set(key, `propdef-${propCounter++}`);
      }
    }
  }

  const elementXml = spec.nodes
    .map((node) => {
      const elemId = `el-${sanitizeFilename(node.id)}`;
      const propsEntries = node.properties ? Object.entries(node.properties) : [];
      const propertiesBlock =
        propsEntries.length > 0
          ? `\n      <properties>\n${propsEntries
              .map(([k, v]) => {
                const defId = propKeyToDefId.get(k) || 'propdef-1';
                return `        <property propertyDefinitionRef="${defId}">\n          <value xml:lang="en">${escapeXml(v)}</value>\n        </property>`;
              })
              .join('\n')}\n      </properties>`
          : '';
      const docBlock = node.documentation
        ? `\n      <documentation xml:lang="en">${escapeXml(node.documentation)}</documentation>`
        : '';

      return `    <element identifier="${elemId}" xsi:type="${node.type}">\n      <name xml:lang="en">${escapeXml(node.name)}</name>${docBlock}${propertiesBlock}\n    </element>`;
    })
    .join('\n');

  const nodeIdSet = new Set(spec.nodes.map((n) => n.id));
  const validRelations = spec.relationships.filter(
    (rel) => nodeIdSet.has(rel.sourceId) && nodeIdSet.has(rel.targetId)
  );

  const relationsXml = validRelations
    .map((rel) => {
      const relId = `rel-${sanitizeFilename(rel.id)}`;
      const srcEl = `el-${sanitizeFilename(rel.sourceId)}`;
      const tgtEl = `el-${sanitizeFilename(rel.targetId)}`;
      const nameBlock = rel.name
        ? `\n      <name xml:lang="en">${escapeXml(rel.name)}</name>`
        : '';
      const docBlock = rel.documentation
        ? `\n      <documentation xml:lang="en">${escapeXml(rel.documentation)}</documentation>`
        : '';
      return `    <relationship identifier="${relId}" source="${srcEl}" target="${tgtEl}" xsi:type="${rel.type}">${nameBlock}${docBlock}\n    </relationship>`;
    })
    .join('\n');

  const propertyDefsXml =
    propKeyToDefId.size > 0
      ? `  <propertyDefinitions>\n${Array.from(propKeyToDefId.entries())
          .map(
            ([key, defId]) =>
              `    <propertyDefinition identifier="${defId}" type="string">\n      <name xml:lang="en">${escapeXml(key)}</name>\n    </propertyDefinition>`
          )
          .join('\n')}\n  </propertyDefinitions>`
      : '';

  const viewNodesXml = spec.nodes
    .map((node) => {
      const elemId = `el-${sanitizeFilename(node.id)}`;
      const vNodeId = `vn-${sanitizeFilename(node.id)}`;
      const [fr, fg, fb] = node.fillRgb ?? [15, 23, 42];
      const [lr, lg, lb] = node.lineRgb ?? [34, 211, 238];
      return `        <node identifier="${vNodeId}" elementRef="${elemId}" xsi:type="Element" x="${Math.round(node.x)}" y="${Math.round(node.y)}" w="${Math.round(node.w)}" h="${Math.round(node.h)}">\n          <style>\n            <fillColor r="${fr}" g="${fg}" b="${fb}" a="100"/>\n            <lineColor r="${lr}" g="${lg}" b="${lb}" a="100"/>\n          </style>\n        </node>`;
    })
    .join('\n');

  const viewConnectionsXml = validRelations
    .map((rel) => {
      const relId = `rel-${sanitizeFilename(rel.id)}`;
      const vConnId = `vc-${sanitizeFilename(rel.id)}`;
      const srcVn = `vn-${sanitizeFilename(rel.sourceId)}`;
      const tgtVn = `vn-${sanitizeFilename(rel.targetId)}`;
      return `        <connection identifier="${vConnId}" relationshipRef="${relId}" xsi:type="Relationship" source="${srcVn}" target="${tgtVn}"/>`;
    })
    .join('\n');

  return `<?xml version="1.0" encoding="UTF-8"?>
<model xmlns="http://www.opengroup.org/xsd/archimate/3.0/"
       xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
       xmlns:dc="http://purl.org/dc/elements/1.1/"
       xsi:schemaLocation="http://www.opengroup.org/xsd/archimate/3.0/ http://www.opengroup.org/xsd/archimate/3.1/archimate3_Diagram.xsd"
       identifier="${safeModelId}">
  <name xml:lang="en">${escapeXml(spec.modelName)}</name>
  <documentation xml:lang="en">${escapeXml(spec.documentation)}</documentation>
  <metadata>
    <schema>Dublin Core</schema>
    <schemaversion>1.1</schemaversion>
    <dc:title>${escapeXml(spec.modelName)}</dc:title>
    <dc:creator>AegisCore XDR Architecture Studio</dc:creator>
    <dc:date>${nowIso}</dc:date>
    <dc:description>${escapeXml(spec.documentation)}</dc:description>
  </metadata>
  <elements>
${elementXml}
  </elements>
  <relationships>
${relationsXml}
  </relationships>
${propertyDefsXml ? `${propertyDefsXml}\n` : ''}  <views>
    <diagrams>
      <view identifier="view-${sanitizeFilename(spec.modelId)}" xsi:type="Diagram">
        <name xml:lang="en">${escapeXml(spec.viewName)}</name>
${viewNodesXml}
${viewConnectionsXml}
      </view>
    </diagrams>
  </views>
</model>
`;
}

/**
 * Downloads the ArchiMate 3.1 Open Exchange Format XML model file (.archimate.xml).
 */
export function exportArchimateModel(spec: ArchimateModelSpec, filenameBase: string): boolean {
  if (!spec || spec.nodes.length === 0) return false;
  const xml = buildArchimateExchangeXml(spec);
  triggerBlobDownload(
    xml,
    `${sanitizeFilename(filenameBase)}.archimate.xml`,
    'application/xml;charset=utf-8'
  );
  return true;
}
