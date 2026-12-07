import React, { useEffect, useMemo, useRef, useState } from 'react';
import * as d3 from 'd3';
import {
  Code2,
  Play,
  CheckCircle2,
  AlertTriangle,
  Copy,
  Check,
  Search,
  RefreshCw,
  Table2,
  Braces,
  GitFork,
  BookOpen,
  RotateCcw,
  History,
  Plus,
  Sliders,
  Sparkles,
  Download,
  Wand2,
} from 'lucide-react';
import { useFirebase } from '../context/FirebaseContext';
import {
  executeGraphQL,
  SOC_OVERVIEW_BATCH_QUERY,
  FORENSIC_ASSET_JOINS_QUERY,
  FORENSIC_DB_HEALTH_QUERY,
  RED_TEAM_STATE_QUERY,
} from '../lib/graphqlClient';

interface ParsedSchemaField {
  name: string;
  args: string;
  returnType: string;
  baseReturnType: string;
}

interface ParsedSchemaType {
  kind: 'type' | 'input';
  name: string;
  fields: ParsedSchemaField[];
}

interface QueryPreset {
  id: string;
  label: string;
  description: string;
  query: string;
  variablesJson: string;
}

interface QueryHistoryEntry {
  id: string;
  executedAt: string;
  rootFields: string[];
  latencyMs: number;
  status: 'OK' | 'ERROR';
  query: string;
  variablesJson: string;
}

interface AutocompleteCandidate {
  label: string;
  detail: string;
  insertText: string;
  kind: 'field' | 'keyword';
}

const QUERY_PRESETS: QueryPreset[] = [
  {
    id: 'forensic-joins',
    label: 'Forensic Asset Joins',
    description: '5-table PostgreSQL join across assets, forensic ledger, threat chains & NSX policies',
    query: FORENSIC_ASSET_JOINS_QUERY,
    variablesJson: JSON.stringify({ tier: 'ALL', criticality: 'CRITICAL', search: '' }, null, 2),
  },
  {
    id: 'inline-dmz-join',
    label: 'Ad-Hoc Inline Filter (DMZ)',
    description: 'Ad-hoc inline GraphQL arguments filtering PERIMETER_DMZ assets & forensic history',
    query: `query AdHocDmzForensicDrilldown {\n  forensicAssetJoins(tier: "PERIMETER_DMZ") {\n    joinedTablesCount\n    sqlJoinLatencyMs\n    totalMatchedAssets\n    records {\n      assetCode\n      hostname\n      ipAddress\n      forensicEventCount\n      threatChainCount\n      nsxPolicyCount\n      latestIncidentId\n      stateHistory {\n        eventId\n        sourceTable\n        changeType\n        severity\n      }\n    }\n  }\n}`,
    variablesJson: '{}',
  },
  {
    id: 'soc-batch',
    label: 'Batched SOC Snapshot',
    description: 'Single-roundtrip SOC KPIs + filtered relational assets + OSS database engines',
    query: SOC_OVERVIEW_BATCH_QUERY,
    variablesJson: JSON.stringify({ tier: 'ALL', criticality: 'ALL' }, null, 2),
  },
  {
    id: 'pg-health',
    label: 'PostgreSQL Health Probe',
    description: 'Live ingestion rate (eps), heap/index/WAL storage utilization, and SQL query latency',
    query: FORENSIC_DB_HEALTH_QUERY,
    variablesJson: '{}',
  },
  {
    id: 'red-team',
    label: 'Red Team & Targets',
    description: 'Relational target scope and persisted DORA TLPT Red Team exercise runs',
    query: RED_TEAM_STATE_QUERY,
    variablesJson: '{}',
  },
  {
    id: 'schema-sdl',
    label: 'Schema Introspection',
    description: 'Inspect live server SDL and open-source database federation catalog',
    query: `query IntrospectFederatedSchema {\n  openSourceDatabases {\n    name\n    license\n    role\n    graphqlLayer\n  }\n  __schema {\n    sdl\n  }\n}`,
    variablesJson: '{}',
  },
];

const GRAPHQL_KEYWORDS = new Set(['query', 'mutation', 'fragment', 'on', 'true', 'false', 'null']);

function formatGraphqlDocument(raw: string): string {
  const lines = raw
    .replace(/\r\n/g, '\n')
    .split('\n')
    .map((l) => l.trim())
    .filter((l) => l.length > 0);
  let indent = 0;
  const out: string[] = [];
  for (const line of lines) {
    if (line.startsWith('}')) {
      indent = Math.max(0, indent - 1);
    }
    out.push(`${'  '.repeat(indent)}${line}`);
    const opens = (line.match(/\{/g) || []).length;
    const closes = (line.match(/\}/g) || []).length;
    if (line.startsWith('}')) {
      indent = Math.max(0, indent + opens - (closes - 1));
    } else {
      indent = Math.max(0, indent + opens - closes);
    }
  }
  return out.join('\n');
}

function parseGraphqlSdl(sdl: string): ParsedSchemaType[] {
  const types: ParsedSchemaType[] = [];
  const blockRegex = /(type|input)\s+([A-Za-z0-9_]+)\s*\{([^}]*)\}/g;
  let match: RegExpExecArray | null;
  while ((match = blockRegex.exec(sdl)) !== null) {
    const kind = match[1] as 'type' | 'input';
    const name = match[2];
    const body = match[3];
    const fields: ParsedSchemaField[] = [];
    for (const rawLine of body.split('\n')) {
      const line = rawLine.trim();
      if (!line || line.startsWith('#')) continue;
      const fieldMatch = /^([A-Za-z0-9_]+)(\([^)]*\))?\s*:\s*(.+)$/.exec(line);
      if (fieldMatch) {
        const returnType = fieldMatch[3].trim();
        const baseReturnType = returnType.replace(/[\[\]!]/g, '');
        fields.push({
          name: fieldMatch[1],
          args: fieldMatch[2] || '',
          returnType,
          baseReturnType,
        });
      }
    }
    types.push({ kind, name, fields });
  }
  return types;
}

/**
 * Pure React GraphQL syntax highlighter (zero dangerouslySetInnerHTML).
 */
function renderHighlightedGraphql(code: string): React.ReactNode[] {
  const tokens: React.ReactNode[] = [];
  const regex =
    /(#[^\n]*)|("(?:\\.|[^"\\])*")|(\$[A-Za-z_][A-Za-z0-9_]*)|(\b\d+(?:\.\d+)?\b)|([A-Za-z_][A-Za-z0-9_]*)|([{}()[\]:,!])|(\s+)|(.)/g;
  let match: RegExpExecArray | null;
  let idx = 0;

  while ((match = regex.exec(code)) !== null) {
    const key = idx++;
    if (match[1]) {
      tokens.push(
        <span key={key} className="text-slate-500 italic">
          {match[1]}
        </span>
      );
    } else if (match[2]) {
      tokens.push(
        <span key={key} className="text-emerald-300">
          {match[2]}
        </span>
      );
    } else if (match[3]) {
      tokens.push(
        <span key={key} className="text-violet-300 font-semibold">
          {match[3]}
        </span>
      );
    } else if (match[4]) {
      tokens.push(
        <span key={key} className="text-amber-300">
          {match[4]}
        </span>
      );
    } else if (match[5]) {
      const word = match[5];
      if (GRAPHQL_KEYWORDS.has(word)) {
        tokens.push(
          <span key={key} className="text-fuchsia-400 font-semibold">
            {word}
          </span>
        );
      } else if (/^[A-Z]/.test(word)) {
        tokens.push(
          <span key={key} className="text-amber-200">
            {word}
          </span>
        );
      } else {
        tokens.push(
          <span key={key} className="text-cyan-200">
            {word}
          </span>
        );
      }
    } else if (match[6]) {
      tokens.push(
        <span key={key} className="text-slate-400">
          {match[6]}
        </span>
      );
    } else {
      tokens.push(<React.Fragment key={key}>{match[0]}</React.Fragment>);
    }
  }
  // Trailing newline ensures overlay height matches textarea scrollHeight
  tokens.push(<React.Fragment key="trail">{'\n'}</React.Fragment>);
  return tokens;
}

/**
 * Resolves the enclosing GraphQL parent type at the user's caret index
 * so schema-aware auto-complete suggests valid fields for the active block.
 */
function inferEnclosingGraphqlType(
  queryText: string,
  cursorPos: number,
  parsedTypes: ParsedSchemaType[]
): string {
  const before = queryText.slice(0, cursorPos);
  const typeMap = new Map<string, ParsedSchemaType>(parsedTypes.map((t) => [t.name, t]));
  const rootType = /^\s*mutation\b/i.test(before) ? 'Mutation' : 'Query';
  const stack: string[] = [];

  let i = 0;
  let token = '';
  let insideParens = 0;
  let insideQuotes = false;

  while (i < before.length) {
    const ch = before[i];
    if (ch === '"' && before[i - 1] !== '\\') {
      insideQuotes = !insideQuotes;
      i++;
      continue;
    }
    if (insideQuotes) {
      i++;
      continue;
    }
    if (ch === '(') {
      insideParens++;
      i++;
      continue;
    }
    if (ch === ')') {
      insideParens = Math.max(0, insideParens - 1);
      i++;
      continue;
    }
    if (insideParens > 0) {
      i++;
      continue;
    }

    if (ch === '{') {
      if (stack.length === 0) {
        stack.push(rootType);
      } else {
        const parentName = stack[stack.length - 1];
        const parent = typeMap.get(parentName);
        const fieldName = token.trim().split(/[\s:]/).pop() || '';
        const matchedField = parent?.fields.find((f) => f.name === fieldName);
        stack.push(matchedField ? matchedField.baseReturnType : parentName);
      }
      token = '';
      i++;
      continue;
    }
    if (ch === '}') {
      if (stack.length > 0) stack.pop();
      token = '';
      i++;
      continue;
    }
    if (ch === '\n' || ch === '\r' || ch === ',') {
      token = '';
      i++;
      continue;
    }
    token += ch;
    i++;
  }

  return stack[stack.length - 1] || rootType;
}

function validateGraphqlDocument(
  queryText: string,
  variablesJson: string,
  parsedTypes: ParsedSchemaType[]
): {
  valid: boolean;
  issues: string[];
  detectedRootFields: string[];
  operationKind: 'query' | 'mutation';
  maxDepth: number;
} {
  const issues: string[] = [];
  const trimmed = queryText.trim();
  const isMutation = /^\s*mutation\b/i.test(trimmed);
  const operationKind: 'query' | 'mutation' = isMutation ? 'mutation' : 'query';

  if (!trimmed) {
    issues.push('Query document cannot be empty.');
  }

  let braceDepth = 0;
  let maxDepth = 0;
  let parenDepth = 0;
  let inString = false;
  for (let i = 0; i < trimmed.length; i++) {
    const ch = trimmed[i];
    if (ch === '"' && trimmed[i - 1] !== '\\') {
      inString = !inString;
      continue;
    }
    if (inString) continue;
    if (ch === '{') {
      braceDepth++;
      if (braceDepth > maxDepth) maxDepth = braceDepth;
    }
    if (ch === '}') braceDepth--;
    if (ch === '(') parenDepth++;
    if (ch === ')') parenDepth--;
    if (braceDepth < 0) {
      issues.push('Unexpected closing brace "}" before matching opening brace.');
      break;
    }
    if (parenDepth < 0) {
      issues.push('Unexpected closing parenthesis ")" before matching opening parenthesis.');
      break;
    }
  }
  if (braceDepth > 0) issues.push(`Unclosed selection set: missing ${braceDepth} closing "}" brace(s).`);
  if (parenDepth > 0) issues.push(`Unclosed argument list: missing ${parenDepth} closing ")" parenthesis.`);
  if (maxDepth > 8) {
    issues.push(`Query depth (${maxDepth}) exceeds NSX WAF nesting limit (max 8).`);
  }

  const typeMap = new Map<string, ParsedSchemaType>(parsedTypes.map((t) => [t.name, t]));
  const detectedRootFields: string[] = [];
  const firstOpen = trimmed.indexOf('{');

  if (firstOpen === -1) {
    issues.push('Missing top-level selection block "{ ... }".');
  } else if (braceDepth === 0 && parenDepth === 0) {
    const rootTypeName = isMutation ? 'Mutation' : 'Query';

    const validateBlock = (blockStartIdx: number, parentTypeName: string, depth: number): number => {
      const parentType = typeMap.get(parentTypeName);
      const validMap = new Map<string, ParsedSchemaField>();
      if (parentType) {
        parentType.fields.forEach((f) => validMap.set(f.name, f));
      }

      let i = blockStartIdx + 1;
      let token = '';
      let insideParens = 0;
      let insideQuotes = false;

      const checkScalarToken = (tok: string) => {
        const clean = tok.trim();
        if (!clean || clean === '__typename') return;
        if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(clean)) return;
        if (depth === 1) detectedRootFields.push(clean);
        if (parentType && clean !== '__schema' && !validMap.has(clean)) {
          issues.push(`Unknown field "${clean}" on GraphQL type "${parentTypeName}".`);
        }
      };

      while (i < trimmed.length) {
        const ch = trimmed[i];
        if (ch === '"' && trimmed[i - 1] !== '\\') {
          insideQuotes = !insideQuotes;
          i++;
          continue;
        }
        if (insideQuotes) {
          i++;
          continue;
        }
        if (ch === '#') {
          while (i < trimmed.length && trimmed[i] !== '\n') i++;
          continue;
        }
        if (ch === '(') {
          insideParens++;
          i++;
          continue;
        }
        if (ch === ')') {
          insideParens = Math.max(0, insideParens - 1);
          i++;
          continue;
        }
        if (insideParens > 0) {
          i++;
          continue;
        }

        if (ch === '{') {
          const fieldName = token.trim().split(/[\s:]/).pop() || '';
          token = '';
          if (depth === 1 && fieldName) detectedRootFields.push(fieldName);
          let nextTypeName = '';
          if (fieldName === '__schema') {
            nextTypeName = '__Schema';
          } else if (parentType) {
            const schemaField = validMap.get(fieldName);
            if (!schemaField && fieldName) {
              issues.push(`Unknown field "${fieldName}" on GraphQL type "${parentTypeName}".`);
            } else if (schemaField) {
              nextTypeName = schemaField.baseReturnType;
            }
          }
          i = validateBlock(i, nextTypeName, depth + 1);
          continue;
        }

        if (ch === '}') {
          if (token.trim()) {
            const parts = token.trim().split(/[\s,]+/);
            parts.forEach((p) => checkScalarToken(p.includes(':') ? p.split(':').pop() || '' : p));
          }
          return i + 1;
        }

        if (ch === '\n' || ch === '\r' || ch === ',') {
          if (token.trim()) {
            const parts = token.trim().split(/\s+/);
            parts.forEach((p) => checkScalarToken(p.includes(':') ? p.split(':').pop() || '' : p));
            token = '';
          }
          i++;
          continue;
        }

        token += ch;
        i++;
      }
      return i;
    };

    validateBlock(firstOpen, rootTypeName, 1);

    if (trimmed && detectedRootFields.length === 0) {
      issues.push(`Select at least one valid ${rootTypeName} field inside "{ ... }".`);
    }
  }

  if (variablesJson.trim()) {
    try {
      const parsed = JSON.parse(variablesJson);
      if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
        issues.push('Variables must be a valid JSON object (e.g. { "tier": "ALL" }).');
      }
    } catch {
      issues.push('Variables JSON contains a syntax error.');
    }
  }

  return {
    valid: issues.length === 0,
    issues: Array.from(new Set(issues)),
    detectedRootFields: Array.from(new Set(detectedRootFields)),
    operationKind,
    maxDepth,
  };
}

function extractTabularArrays(
  data: Record<string, unknown> | null
): Array<{ path: string; rows: Array<Record<string, unknown>> }> {
  if (!data) return [];
  const collections: Array<{ path: string; rows: Array<Record<string, unknown>> }> = [];

  const visit = (node: unknown, path: string) => {
    if (Array.isArray(node)) {
      if (node.length > 0 && typeof node[0] === 'object' && node[0] !== null) {
        collections.push({ path, rows: node as Array<Record<string, unknown>> });
      }
      return;
    }
    if (node && typeof node === 'object') {
      for (const [key, value] of Object.entries(node as Record<string, unknown>)) {
        visit(value, path ? `${path}.${key}` : key);
      }
    }
  };

  visit(data, '');
  return collections;
}

export const GraphqlSchemaExplorerPlayground: React.FC = () => {
  const { user } = useFirebase();
  const [sdlText, setSdlText] = useState<string>('');
  const [isLoadingSdl, setIsLoadingSdl] = useState<boolean>(false);
  const [schemaSearch, setSchemaSearch] = useState<string>('');
  const [selectedTypeName, setSelectedTypeName] = useState<string>('Query');
  const [leftTabMode, setLeftTabMode] = useState<'builder' | 'schema'>('builder');

  // Visual Query Architect Builder State
  const [builderRootField, setBuilderRootField] = useState<string>('forensicAssetJoins');
  const [builderTierArg, setBuilderTierArg] = useState<string>('ALL');
  const [builderCritArg, setBuilderCritArg] = useState<string>('ALL');
  const [builderSearchArg, setBuilderSearchArg] = useState<string>('');
  const [builderSelectedFields, setBuilderSelectedFields] = useState<string[]>([
    'joinedTablesCount',
    'sqlJoinLatencyMs',
    'totalMatchedAssets',
    'records',
  ]);

  const [activePresetId, setActivePresetId] = useState<string>(QUERY_PRESETS[0].id);
  const [queryText, setQueryText] = useState<string>(QUERY_PRESETS[0].query);
  const [variablesJson, setVariablesJson] = useState<string>(QUERY_PRESETS[0].variablesJson);
  const [isExecuting, setIsExecuting] = useState<boolean>(false);
  const [resultData, setResultData] = useState<Record<string, unknown> | null>(null);
  const [resultError, setResultError] = useState<string | null>(null);
  const [latencyMs, setLatencyMs] = useState<number | null>(null);
  const [payloadBytes, setPayloadBytes] = useState<number | null>(null);
  const [resultViewMode, setResultViewMode] = useState<'table' | 'graph' | 'json'>('table');
  const [copiedJson, setCopiedJson] = useState<boolean>(false);
  const [queryHistory, setQueryHistory] = useState<QueryHistoryEntry[]>([]);

  // Schema-Aware Auto-Complete State
  const [cursorPos, setCursorPos] = useState<number>(0);
  const [showAutocomplete, setShowAutocomplete] = useState<boolean>(false);
  const [autocompleteIdx, setAutocompleteIdx] = useState<number>(0);

  const graphContainerRef = useRef<HTMLDivElement | null>(null);
  const queryEditorRef = useRef<HTMLTextAreaElement | null>(null);
  const highlightPreRef = useRef<HTMLPreElement | null>(null);

  const loadSdl = async () => {
    setIsLoadingSdl(true);
    try {
      const resp = await fetch('/api/graphql/sdl');
      if (resp.ok) {
        setSdlText(await resp.text());
      }
    } catch {
      setSdlText('');
    } finally {
      setIsLoadingSdl(false);
    }
  };

  useEffect(() => {
    void loadSdl();
  }, []);

  const parsedTypes = useMemo(() => parseGraphqlSdl(sdlText), [sdlText]);
  const queryTypeObj = useMemo(
    () => parsedTypes.find((t) => t.name === 'Query') || null,
    [parsedTypes]
  );

  // Fields available for currently selected Visual Builder root field
  const builderTargetType = useMemo(() => {
    const rootFieldDef = queryTypeObj?.fields.find((f) => f.name === builderRootField);
    if (!rootFieldDef) return null;
    return parsedTypes.find((t) => t.name === rootFieldDef.baseReturnType) || null;
  }, [queryTypeObj, builderRootField, parsedTypes]);

  // Reset selected checkboxes when switching Visual Builder root field
  useEffect(() => {
    if (!builderTargetType) return;
    setBuilderSelectedFields(builderTargetType.fields.slice(0, 6).map((f) => f.name));
  }, [builderTargetType?.name]);

  const filteredTypes = useMemo(() => {
    const q = schemaSearch.trim().toLowerCase();
    if (!q) return parsedTypes;
    return parsedTypes.filter(
      (t) =>
        t.name.toLowerCase().includes(q) ||
        t.fields.some(
          (f) =>
            f.name.toLowerCase().includes(q) || f.returnType.toLowerCase().includes(q)
        )
    );
  }, [parsedTypes, schemaSearch]);

  const activeSchemaType = useMemo(
    () =>
      parsedTypes.find((t) => t.name === selectedTypeName) ||
      parsedTypes.find((t) => t.name === 'Query') ||
      parsedTypes[0] ||
      null,
    [parsedTypes, selectedTypeName]
  );

  const validation = useMemo(
    () => validateGraphqlDocument(queryText, variablesJson, parsedTypes),
    [queryText, variablesJson, parsedTypes]
  );

  // Compute schema-aware autocomplete candidates at current caret position
  const autocompleteInfo = useMemo(() => {
    const before = queryText.slice(0, cursorPos);
    const tokenMatch = /([A-Za-z_][A-Za-z0-9_]*)$/.exec(before);
    const prefix = tokenMatch ? tokenMatch[1] : '';
    const enclosingTypeName = inferEnclosingGraphqlType(queryText, cursorPos, parsedTypes);
    const enclosingType = parsedTypes.find((t) => t.name === enclosingTypeName);

    const candidates: AutocompleteCandidate[] = [];
    if (enclosingType) {
      for (const f of enclosingType.fields) {
        if (!prefix || f.name.toLowerCase().startsWith(prefix.toLowerCase())) {
          const isComplex = parsedTypes.some((t) => t.name === f.baseReturnType);
          candidates.push({
            label: f.name,
            detail: `${f.returnType}${f.args ? ` ${f.args}` : ''}`,
            insertText: isComplex ? `${f.name} {\n    \n  }` : f.name,
            kind: 'field',
          });
        }
      }
    }
    return {
      prefix,
      enclosingTypeName,
      candidates: candidates.slice(0, 8),
    };
  }, [queryText, cursorPos, parsedTypes]);

  const applyAutocomplete = (candidate: AutocompleteCandidate) => {
    const editor = queryEditorRef.current;
    const prefixLen = autocompleteInfo.prefix.length;
    const replaceStart = Math.max(0, cursorPos - prefixLen);
    const nextText =
      queryText.slice(0, replaceStart) + candidate.insertText + queryText.slice(cursorPos);
    setQueryText(nextText);
    setActivePresetId('custom');
    setShowAutocomplete(false);

    const nextCaret = replaceStart + candidate.insertText.length;
    setCursorPos(nextCaret);
    window.requestAnimationFrame(() => {
      if (editor) {
        editor.focus();
        editor.setSelectionRange(nextCaret, nextCaret);
      }
    });
  };

  const runQuery = async (overrideQuery?: string, overrideVars?: string) => {
    const qText = overrideQuery ?? queryText;
    const vText = overrideVars ?? variablesJson;
    setIsExecuting(true);
    setResultError(null);

    try {
      const parsedVars = vText.trim() ? (JSON.parse(vText) as Record<string, unknown>) : {};
      const idToken = user && user.emailVerified ? await user.getIdToken() : null;
      const res = await executeGraphQL<Record<string, unknown>>(qText, parsedVars, idToken);
      setLatencyMs(res.latencyMs);
      const hasErr = Boolean(res.errors && res.errors.length > 0);
      if (hasErr) {
        setResultError(res.errors![0].message);
        setResultData(res.data || null);
      } else {
        setResultData(res.data || null);
        setPayloadBytes(new Blob([JSON.stringify(res.data || {})]).size);
      }
      const docCheck = validateGraphqlDocument(qText, vText, parsedTypes);
      setQueryHistory((prev) => [
        {
          id: `${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
          executedAt: new Date().toISOString().slice(11, 19),
          rootFields: docCheck.detectedRootFields.length
            ? docCheck.detectedRootFields
            : Object.keys(res.data || {}),
          latencyMs: res.latencyMs,
          status: hasErr ? 'ERROR' : 'OK',
          query: qText,
          variablesJson: vText,
        },
        ...prev.slice(0, 5),
      ]);
    } catch (err) {
      setResultError(err instanceof Error ? err.message : 'GraphQL execution error.');
    } finally {
      setIsExecuting(false);
    }
  };

  useEffect(() => {
    void runQuery(QUERY_PRESETS[0].query, QUERY_PRESETS[0].variablesJson);
  }, []);

  const handleSynthesizeVisualQuery = (executeNow: boolean) => {
    const rootFieldDef = queryTypeObj?.fields.find((f) => f.name === builderRootField);
    const argsParts: string[] = [];
    if (rootFieldDef?.args.includes('tier') && builderTierArg !== 'ALL') {
      argsParts.push(`tier: "${builderTierArg}"`);
    }
    if (rootFieldDef?.args.includes('criticality') && builderCritArg !== 'ALL') {
      argsParts.push(`criticality: "${builderCritArg}"`);
    }
    if (rootFieldDef?.args.includes('search') && builderSearchArg.trim()) {
      argsParts.push(`search: "${builderSearchArg.trim().replace(/"/g, '')}"`);
    }
    if (rootFieldDef?.args.includes('limit')) {
      argsParts.push('limit: 15');
    }
    const argClause = argsParts.length > 0 ? `(${argsParts.join(', ')})` : '';

    const chosen = builderSelectedFields.length > 0
      ? builderSelectedFields
      : builderTargetType?.fields.slice(0, 4).map((f) => f.name) || [];

    const renderedSelections = chosen.map((fname) => {
      const fDef = builderTargetType?.fields.find((f) => f.name === fname);
      const nestedType = fDef ? parsedTypes.find((t) => t.name === fDef.baseReturnType) : null;
      if (nestedType) {
        const nestedFields = nestedType.fields
          .filter((nf) => !parsedTypes.some((t) => t.name === nf.baseReturnType))
          .slice(0, 6)
          .map((nf) => `      ${nf.name}`)
          .join('\n');
        return `    ${fname} {\n${nestedFields}\n    }`;
      }
      return `    ${fname}`;
    });

    const built =
      renderedSelections.length > 0
        ? `query Architect_${builderRootField} {\n  ${builderRootField}${argClause} {\n${renderedSelections.join('\n')}\n  }\n}`
        : `query Architect_${builderRootField} {\n  ${builderRootField}${argClause}\n}`;

    setActivePresetId('custom');
    setQueryText(built);
    setVariablesJson('{}');
    if (executeNow) {
      void runQuery(built, '{}');
    }
  };

  const handleSelectPreset = (preset: QueryPreset) => {
    setActivePresetId(preset.id);
    setQueryText(preset.query);
    setVariablesJson(preset.variablesJson);
    void runQuery(preset.query, preset.variablesJson);
  };

  const handleBuildQueryForField = (field: ParsedSchemaField) => {
    const targetType = parsedTypes.find((t) => t.name === field.baseReturnType);
    const subFields = targetType
      ? targetType.fields
          .filter((sf) => !parsedTypes.some((t) => t.name === sf.baseReturnType))
          .slice(0, 7)
          .map((sf) => `    ${sf.name}`)
          .join('\n')
      : '';
    const built = subFields
      ? `query Explore_${field.name} {\n  ${field.name} {\n${subFields}\n  }\n}`
      : `query Explore_${field.name} {\n  ${field.name}\n}`;
    setActivePresetId('custom');
    setQueryText(built);
    setVariablesJson('{}');
  };

  const handleInsertChildField = (field: ParsedSchemaField) => {
    const editor = queryEditorRef.current;
    const snippet = field.name;
    if (editor && typeof editor.selectionStart === 'number') {
      const start = editor.selectionStart;
      const end = editor.selectionEnd ?? start;
      const updated = `${queryText.slice(0, start)}${snippet}${queryText.slice(end)}`;
      setQueryText(updated);
      setActivePresetId('custom');
      window.requestAnimationFrame(() => {
        editor.focus();
        const pos = start + snippet.length;
        editor.setSelectionRange(pos, pos);
        setCursorPos(pos);
      });
      return;
    }
    const lastBrace = queryText.lastIndexOf('}');
    if (lastBrace > 0) {
      setQueryText(`${queryText.slice(0, lastBrace)}  ${snippet}\n${queryText.slice(lastBrace)}`);
      setActivePresetId('custom');
    }
  };

  const tabularCollections = useMemo(() => extractTabularArrays(resultData), [resultData]);

  // Render D3 Forensic Entity Relationship Graph for GraphQL Result
  useEffect(() => {
    if (resultViewMode !== 'graph') return;
    const container = graphContainerRef.current;
    if (!container || !resultData) return;

    const prefersReducedMotion =
      typeof window !== 'undefined' &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches;

    const drawGraph = () => {
      const width = Math.max(440, container.clientWidth);
      const height = 280;
      const rootEl = d3.select(container);
      rootEl.selectAll('*').remove();

      interface GraphNode {
        id: string;
        label: string;
        sublabel: string;
        depth: number;
        color: string;
        children?: GraphNode[];
      }

      const rootChildren: GraphNode[] = Object.entries(resultData).map(([key, val]) => {
        const children: GraphNode[] = [];
        if (Array.isArray(val)) {
          val.slice(0, 5).forEach((item, idx) => {
            const obj = (item && typeof item === 'object' ? item : {}) as Record<string, unknown>;
            const lbl = String(
              obj.assetCode || obj.hostname || obj.name || obj.exerciseCode || obj.entryCode || `Row ${idx + 1}`
            );
            children.push({
              id: `${key}-${idx}`,
              label: lbl.slice(0, 22),
              sublabel: String(obj.criticality || obj.assetTier || obj.license || obj.status || 'Entity'),
              depth: 2,
              color: '#38bdf8',
            });
          });
        } else if (val && typeof val === 'object') {
          const obj = val as Record<string, unknown>;
          const nestedRecords = Array.isArray(obj.records) ? obj.records : null;
          if (nestedRecords) {
            nestedRecords.slice(0, 5).forEach((rec, idx) => {
              const r = (rec && typeof rec === 'object' ? rec : {}) as Record<string, unknown>;
              const histCount = Array.isArray(r.stateHistory) ? r.stateHistory.length : 0;
              children.push({
                id: `${key}-rec-${idx}`,
                label: String(r.hostname || r.assetCode || `Asset ${idx + 1}`).slice(0, 22),
                sublabel: `${String(r.forensicEventCount ?? 0)} logs · ${histCount} events`,
                depth: 2,
                color: '#34d399',
              });
            });
          } else {
            Object.entries(obj)
              .slice(0, 5)
              .forEach(([k, v]) => {
                children.push({
                  id: `${key}-${k}`,
                  label: k.slice(0, 22),
                  sublabel: String(v).slice(0, 24),
                  depth: 2,
                  color: '#fbbf24',
                });
              });
          }
        }
        return {
          id: key,
          label: key,
          sublabel: Array.isArray(val) ? `${val.length} records` : 'Resolved Object',
          depth: 1,
          color: '#22d3ee',
          children,
        };
      });

      const treeData: GraphNode = {
        id: 'graphql-root',
        label: '/api/graphql',
        sublabel: 'Validated Query',
        depth: 0,
        color: '#a78bfa',
        children: rootChildren,
      };

      const hierarchy = d3.hierarchy<GraphNode>(treeData);
      const treeLayout = d3.tree<GraphNode>().size([height - 36, width - 230]);
      const laidOut = treeLayout(hierarchy);

      const svg = rootEl
        .append('svg')
        .attr('width', width)
        .attr('height', height)
        .attr('viewBox', `0 0 ${width} ${height}`)
        .attr('role', 'img')
        .attr('aria-label', 'GraphQL query entity relationship graph');

      const g = svg.append('g').attr('transform', 'translate(92,18)');

      const links = g
        .selectAll('path.gql-link')
        .data(laidOut.links())
        .join('path')
        .attr('class', 'gql-link')
        .attr('fill', 'none')
        .attr('stroke', '#334155')
        .attr('stroke-width', 1.5)
        .attr(
          'd',
          d3
            .linkHorizontal<d3.HierarchyPointLink<GraphNode>, d3.HierarchyPointNode<GraphNode>>()
            .x((d) => d.y)
            .y((d) => d.x)
        );

      if (!prefersReducedMotion) {
        links.attr('opacity', 0).transition().duration(300).attr('opacity', 1);
      }

      const nodes = g
        .selectAll('g.gql-node')
        .data(laidOut.descendants())
        .join('g')
        .attr('class', 'gql-node')
        .attr('transform', (d) => `translate(${d.y},${d.x})`);

      nodes
        .append('circle')
        .attr('r', (d) => (d.depth === 0 ? 7 : d.depth === 1 ? 6 : 4.5))
        .attr('fill', (d) => d.data.color)
        .attr('stroke', '#0f172a')
        .attr('stroke-width', 1.5);

      nodes
        .append('text')
        .attr('x', (d) => (d.children ? -11 : 10))
        .attr('y', -2)
        .attr('text-anchor', (d) => (d.children ? 'end' : 'start'))
        .attr('fill', '#f1f5f9')
        .attr('font-size', '11px')
        .attr('font-weight', '600')
        .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
        .text((d) => d.data.label);

      nodes
        .append('text')
        .attr('x', (d) => (d.children ? -11 : 10))
        .attr('y', 11)
        .attr('text-anchor', (d) => (d.children ? 'end' : 'start'))
        .attr('fill', '#94a3b8')
        .attr('font-size', '9.5px')
        .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
        .text((d) => d.data.sublabel);
    };

    drawGraph();
    const ro = new ResizeObserver(() => drawGraph());
    ro.observe(container);
    return () => ro.disconnect();
  }, [resultViewMode, resultData]);

  const handleCopyJson = () => {
    if (!resultData) return;
    navigator.clipboard?.writeText(JSON.stringify(resultData, null, 2)).catch(() => undefined);
    setCopiedJson(true);
    window.setTimeout(() => setCopiedJson(false), 1800);
  };

  const handleExportCsv = () => {
    const firstCol = tabularCollections[0];
    if (!firstCol || firstCol.rows.length === 0) return;
    const headers = Object.keys(firstCol.rows[0]).filter(
      (k) => typeof firstCol.rows[0][k] !== 'object' || firstCol.rows[0][k] === null
    );
    const escapeCell = (v: unknown) => `"${String(v ?? '').replace(/"/g, '""')}"`;
    const csvLines = [
      headers.map(escapeCell).join(','),
      ...firstCol.rows.map((row) => headers.map((h) => escapeCell(row[h])).join(',')),
    ];
    const blob = new Blob([csvLines.join('\n')], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegiscore-graphql-${firstCol.path.replace(/[^a-zA-Z0-9_-]/g, '_')}.csv`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  const activeRootFieldDef = queryTypeObj?.fields.find((f) => f.name === builderRootField);

  return (
    <section
      aria-label="GraphQL Query Architect and Schema Explorer"
      className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-5"
    >
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 pb-4 border-b border-slate-800">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
            <span className="text-cyan-400 font-semibold flex items-center gap-1.5">
              <Code2 className="w-3.5 h-3.5" />
              GraphQL Query Architect &amp; Schema Explorer
            </span>
            <span aria-hidden="true">·</span>
            <span className="font-mono text-slate-300">POST /api/graphql</span>
            <span aria-hidden="true">·</span>
            <span className="font-mono tabular-nums">
              {parsedTypes.length} SDL Types · Auto-Complete &amp; Syntax Highlighting
            </span>
          </div>
          <h2 className="text-base font-bold text-slate-100">
            Interactive Type-Safe Forensic Query Builder, Syntax-Highlighted Editor &amp; Visual Renderer
          </h2>
          <p className="text-xs text-slate-400 max-w-3xl">
            Construct ad-hoc queries against PostgreSQL forensic logs and infrastructure state using the visual field builder or syntax-highlighted editor with schema-aware auto-complete and live depth validation.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={() => void loadSdl()}
            disabled={isLoadingSdl}
            className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs text-slate-200 font-mono flex items-center gap-1.5 whitespace-nowrap cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${isLoadingSdl ? 'animate-spin' : ''}`} />
            Reload SDL
          </button>
          <button
            type="button"
            onClick={() => void runQuery()}
            disabled={isExecuting || !validation.valid}
            className="px-4 py-1.5 rounded-lg bg-cyan-400 hover:bg-cyan-300 disabled:opacity-40 text-slate-950 text-xs font-semibold flex items-center gap-1.5 whitespace-nowrap cursor-pointer"
          >
            <Play className="w-3.5 h-3.5" />
            {isExecuting ? 'Executing...' : 'Run Query'}
          </button>
        </div>
      </div>

      {/* Preset Query Bar */}
      <div className="flex flex-wrap items-center gap-2">
        <span className="text-[11px] font-mono text-slate-400 mr-1">Presets:</span>
        {QUERY_PRESETS.map((preset) => (
          <button
            key={preset.id}
            type="button"
            onClick={() => handleSelectPreset(preset)}
            className={`px-3 py-1.5 rounded-lg border text-xs font-mono transition-colors whitespace-nowrap cursor-pointer ${
              activePresetId === preset.id
                ? 'bg-cyan-500/15 border-cyan-500/60 text-cyan-200 font-semibold'
                : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
            }`}
          >
            {preset.label}
          </button>
        ))}
      </div>

      {/* Main 12-Column Workbench: Left Builder/Schema (4 cols) + Right Syntax Editor & Visualizer (8 cols) */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-stretch">
        {/* Left: Visual Query Builder + Schema Type Explorer Switcher */}
        <div className="xl:col-span-4 flex flex-col bg-slate-950/70 border border-slate-800 rounded-lg p-4 space-y-3">
          <div className="inline-flex p-0.5 bg-slate-900 border border-slate-800 rounded-lg text-[11px] font-mono">
            <button
              type="button"
              onClick={() => setLeftTabMode('builder')}
              className={`flex-1 px-2.5 py-1.5 rounded-md flex items-center justify-center gap-1.5 cursor-pointer ${
                leftTabMode === 'builder'
                  ? 'bg-slate-800 text-cyan-300 font-semibold'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <Sliders className="w-3.5 h-3.5" />
              Visual Builder
            </button>
            <button
              type="button"
              onClick={() => setLeftTabMode('schema')}
              className={`flex-1 px-2.5 py-1.5 rounded-md flex items-center justify-center gap-1.5 cursor-pointer ${
                leftTabMode === 'schema'
                  ? 'bg-slate-800 text-cyan-300 font-semibold'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <BookOpen className="w-3.5 h-3.5" />
              Schema ({parsedTypes.length})
            </button>
          </div>

          {leftTabMode === 'builder' ? (
            <div className="flex-1 flex flex-col space-y-3 text-xs">
              <div className="space-y-1">
                <label htmlFor="architect-root-field" className="text-[11px] font-mono text-slate-400">
                  Root Query Resolver
                </label>
                <select
                  id="architect-root-field"
                  value={builderRootField}
                  onChange={(e) => setBuilderRootField(e.target.value)}
                  className="w-full px-2.5 py-1.5 rounded-md bg-slate-900 border border-slate-800 text-xs font-mono text-cyan-200 focus:outline-none focus:border-cyan-500/60"
                >
                  {(queryTypeObj?.fields || []).map((f) => (
                    <option key={f.name} value={f.name}>
                      {f.name} → {f.returnType}
                    </option>
                  ))}
                </select>
              </div>

              {/* Dynamic Inline Filter Arguments */}
              {activeRootFieldDef && activeRootFieldDef.args && (
                <div className="p-2.5 rounded-md bg-slate-900/80 border border-slate-800 space-y-2">
                  <div className="text-[10px] font-mono uppercase text-slate-500">
                    Inline Filter Arguments
                  </div>
                  <div className="grid grid-cols-2 gap-2">
                    {activeRootFieldDef.args.includes('tier') && (
                      <select
                        value={builderTierArg}
                        onChange={(e) => setBuilderTierArg(e.target.value)}
                        aria-label="Filter asset tier"
                        className="px-2 py-1 rounded bg-slate-950 border border-slate-800 text-[11px] font-mono text-slate-200"
                      >
                        <option value="ALL">tier: ALL</option>
                        <option value="PERIMETER_DMZ">PERIMETER_DMZ</option>
                        <option value="SDDC_MICROSEG">SDDC_MICROSEG</option>
                        <option value="APP_WORKLOAD">APP_WORKLOAD</option>
                        <option value="CORE_DATA_VAULT">CORE_DATA_VAULT</option>
                        <option value="OT_ICS_PURDUE_L2">OT_ICS_PURDUE_L2</option>
                      </select>
                    )}
                    {activeRootFieldDef.args.includes('criticality') && (
                      <select
                        value={builderCritArg}
                        onChange={(e) => setBuilderCritArg(e.target.value)}
                        aria-label="Filter criticality"
                        className="px-2 py-1 rounded bg-slate-950 border border-slate-800 text-[11px] font-mono text-slate-200"
                      >
                        <option value="ALL">criticality: ALL</option>
                        <option value="CRITICAL">CRITICAL</option>
                        <option value="HIGH">HIGH</option>
                        <option value="MEDIUM">MEDIUM</option>
                      </select>
                    )}
                  </div>
                  {activeRootFieldDef.args.includes('search') && (
                    <input
                      type="text"
                      value={builderSearchArg}
                      onChange={(e) => setBuilderSearchArg(e.target.value)}
                      placeholder="search: host, IP, or incident..."
                      className="w-full px-2 py-1 rounded bg-slate-950 border border-slate-800 text-[11px] font-mono text-slate-200 placeholder:text-slate-500"
                    />
                  )}
                </div>
              )}

              {/* Field Checkboxes */}
              <div className="flex-1 overflow-y-auto max-h-60 space-y-1 pr-1">
                <div className="text-[11px] font-mono text-slate-400 flex items-center justify-between pb-1">
                  <span>Select Fields ({builderTargetType?.name || 'Scalar'})</span>
                  <span className="tabular-nums text-slate-500">
                    {builderSelectedFields.length} checked
                  </span>
                </div>
                {builderTargetType ? (
                  builderTargetType.fields.map((field) => {
                    const checked = builderSelectedFields.includes(field.name);
                    return (
                      <label
                        key={field.name}
                        className="flex items-center justify-between gap-2 px-2 py-1.5 rounded bg-slate-900/90 border border-slate-800/80 hover:border-slate-700 cursor-pointer font-mono text-[11px]"
                      >
                        <span className="flex items-center gap-2 min-w-0">
                          <input
                            type="checkbox"
                            checked={checked}
                            onChange={(e) => {
                              setBuilderSelectedFields((prev) =>
                                e.target.checked
                                  ? [...prev, field.name]
                                  : prev.filter((item) => item !== field.name)
                              );
                            }}
                            className="accent-cyan-400 rounded"
                          />
                          <span className="text-slate-100 truncate">{field.name}</span>
                        </span>
                        <span className="text-[10px] text-amber-300 shrink-0">
                          {field.returnType}
                        </span>
                      </label>
                    );
                  })
                ) : (
                  <div className="text-[11px] font-mono text-slate-500 py-3">
                    Scalar return type — no nested sub-fields required.
                  </div>
                )}
              </div>

              <div className="grid grid-cols-2 gap-2 pt-2 border-t border-slate-800">
                <button
                  type="button"
                  onClick={() => handleSynthesizeVisualQuery(false)}
                  className="px-2.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-[11px] font-mono text-slate-200 flex items-center justify-center gap-1 cursor-pointer"
                >
                  <Sparkles className="w-3 h-3 text-cyan-400" />
                  Build to Editor
                </button>
                <button
                  type="button"
                  onClick={() => handleSynthesizeVisualQuery(true)}
                  className="px-2.5 py-1.5 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 text-[11px] font-semibold flex items-center justify-center gap-1 cursor-pointer"
                >
                  <Play className="w-3 h-3" />
                  Build &amp; Run
                </button>
              </div>
            </div>
          ) : (
            <>
              <div className="relative">
                <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
                <input
                  type="text"
                  value={schemaSearch}
                  onChange={(e) => setSchemaSearch(e.target.value)}
                  placeholder="Search types or fields..."
                  aria-label="Search GraphQL schema types"
                  className="w-full pl-8 pr-3 py-1.5 rounded-md bg-slate-900 border border-slate-800 text-xs text-slate-200 placeholder:text-slate-500 focus:outline-none focus:border-cyan-500/60"
                />
              </div>

              <div className="flex flex-wrap gap-1.5 max-h-24 overflow-y-auto pb-1 border-b border-slate-800">
                {filteredTypes.map((t) => (
                  <button
                    key={t.name}
                    type="button"
                    onClick={() => setSelectedTypeName(t.name)}
                    className={`px-2 py-1 rounded text-[11px] font-mono border transition-colors cursor-pointer ${
                      activeSchemaType?.name === t.name
                        ? 'bg-slate-800 border-cyan-500/60 text-cyan-200 font-semibold'
                        : 'bg-slate-900 border-slate-800 text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {t.name}
                  </button>
                ))}
              </div>

              <div className="flex-1 overflow-y-auto max-h-72 space-y-1.5 pr-1">
                {activeSchemaType ? (
                  <>
                    <div className="flex items-center justify-between text-[11px] font-mono text-slate-400 pb-1">
                      <span>
                        {activeSchemaType.kind}{' '}
                        <strong className="text-slate-100">{activeSchemaType.name}</strong>
                      </span>
                      <span>{activeSchemaType.fields.length} fields</span>
                    </div>
                    {activeSchemaType.fields.map((field) => {
                      const isNavigableType = parsedTypes.some(
                        (t) => t.name === field.baseReturnType
                      );
                      return (
                        <div
                          key={field.name}
                          className="p-2 rounded bg-slate-900/90 border border-slate-800/80 flex items-start justify-between gap-2 text-[11px] font-mono"
                        >
                          <div className="min-w-0">
                            <div className="text-slate-100 break-all">
                              <span className="text-cyan-300 font-semibold">{field.name}</span>
                              {field.args && <span className="text-slate-400">{field.args}</span>}
                            </div>
                            <div className="mt-0.5">
                              {isNavigableType ? (
                                <button
                                  type="button"
                                  onClick={() => setSelectedTypeName(field.baseReturnType)}
                                  className="text-emerald-400 hover:text-emerald-300 underline cursor-pointer"
                                >
                                  {field.returnType}
                                </button>
                              ) : (
                                <span className="text-amber-300">{field.returnType}</span>
                              )}
                            </div>
                          </div>

                          {activeSchemaType.name === 'Query' ? (
                            <button
                              type="button"
                              onClick={() => handleBuildQueryForField(field)}
                              className="px-2 py-0.5 rounded bg-slate-800 hover:bg-slate-700 text-[10px] text-cyan-300 shrink-0 cursor-pointer"
                            >
                              Use
                            </button>
                          ) : activeSchemaType.kind === 'type' ? (
                            <button
                              type="button"
                              onClick={() => handleInsertChildField(field)}
                              title={`Insert ${field.name} at cursor`}
                              className="px-1.5 py-0.5 rounded bg-slate-800 hover:bg-slate-700 text-[10px] text-slate-300 hover:text-cyan-300 shrink-0 flex items-center gap-0.5 cursor-pointer"
                            >
                              <Plus className="w-2.5 h-2.5" />
                              Insert
                            </button>
                          ) : null}
                        </div>
                      );
                    })}
                  </>
                ) : (
                  <div className="text-xs text-slate-500 py-6 text-center font-mono">
                    Loading live GraphQL schema definitions...
                  </div>
                )}
              </div>
            </>
          )}
        </div>

        {/* Right: Syntax-Highlighted Query Editor + Auto-Complete + Validation + Result Visualizer */}
        <div className="xl:col-span-8 flex flex-col space-y-4">
          {/* Editors Row */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-3">
            <div className="lg:col-span-8 space-y-1.5 relative">
              <div className="flex items-center justify-between text-xs">
                <label htmlFor="gql-query-editor" className="font-mono text-slate-300 font-semibold">
                  Syntax-Highlighted GraphQL Editor{' '}
                  <span className="text-[10px] font-normal text-slate-500">
                    (Ctrl+Space Auto-Complete · Ctrl+Enter Run)
                  </span>
                </label>
                <div className="flex items-center gap-2.5">
                  <button
                    type="button"
                    onClick={() => setQueryText((prev) => formatGraphqlDocument(prev))}
                    className="text-[11px] font-mono text-slate-400 hover:text-cyan-300 flex items-center gap-1 cursor-pointer"
                  >
                    <Wand2 className="w-3 h-3" />
                    Format
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      const current = QUERY_PRESETS.find((p) => p.id === activePresetId) || QUERY_PRESETS[0];
                      setQueryText(current.query);
                      setVariablesJson(current.variablesJson);
                    }}
                    className="text-[11px] font-mono text-slate-400 hover:text-cyan-300 flex items-center gap-1 cursor-pointer"
                  >
                    <RotateCcw className="w-3 h-3" />
                    Reset
                  </button>
                </div>
              </div>

              {/* Layered Syntax-Highlighted Editor */}
              <div className="relative rounded-lg bg-slate-950 border border-slate-800 focus-within:border-cyan-500/60 overflow-hidden h-[204px]">
                <pre
                  ref={highlightPreRef}
                  aria-hidden="true"
                  className="pointer-events-none absolute inset-0 m-0 p-3 text-xs font-mono leading-relaxed whitespace-pre-wrap break-words overflow-hidden"
                >
                  {renderHighlightedGraphql(queryText)}
                </pre>
                <textarea
                  ref={queryEditorRef}
                  id="gql-query-editor"
                  value={queryText}
                  onChange={(e) => {
                    setQueryText(e.target.value);
                    setActivePresetId('custom');
                    const pos = e.target.selectionStart ?? e.target.value.length;
                    setCursorPos(pos);
                    setAutocompleteIdx(0);
                    const before = e.target.value.slice(0, pos);
                    setShowAutocomplete(/[A-Za-z_][A-Za-z0-9_]*$/.test(before));
                  }}
                  onScroll={(e) => {
                    if (highlightPreRef.current) {
                      highlightPreRef.current.scrollTop = e.currentTarget.scrollTop;
                      highlightPreRef.current.scrollLeft = e.currentTarget.scrollLeft;
                    }
                  }}
                  onClick={(e) => {
                    setCursorPos(e.currentTarget.selectionStart ?? 0);
                  }}
                  onBlur={() => {
                    window.setTimeout(() => setShowAutocomplete(false), 160);
                  }}
                  onKeyDown={(e) => {
                    if ((e.ctrlKey || e.metaKey) && e.key === 'Enter' && validation.valid && !isExecuting) {
                      e.preventDefault();
                      setShowAutocomplete(false);
                      void runQuery();
                      return;
                    }
                    if (e.ctrlKey && e.code === 'Space') {
                      e.preventDefault();
                      setCursorPos(e.currentTarget.selectionStart ?? 0);
                      setAutocompleteIdx(0);
                      setShowAutocomplete(true);
                      return;
                    }
                    if (showAutocomplete && autocompleteInfo.candidates.length > 0) {
                      if (e.key === 'ArrowDown') {
                        e.preventDefault();
                        setAutocompleteIdx((i) => (i + 1) % autocompleteInfo.candidates.length);
                      } else if (e.key === 'ArrowUp') {
                        e.preventDefault();
                        setAutocompleteIdx(
                          (i) => (i - 1 + autocompleteInfo.candidates.length) % autocompleteInfo.candidates.length
                        );
                      } else if (e.key === 'Tab' || e.key === 'Enter') {
                        e.preventDefault();
                        const chosen = autocompleteInfo.candidates[autocompleteIdx];
                        if (chosen) applyAutocomplete(chosen);
                      } else if (e.key === 'Escape') {
                        e.preventDefault();
                        setShowAutocomplete(false);
                      }
                    }
                  }}
                  spellCheck={false}
                  className="relative z-10 w-full h-full p-3 bg-transparent text-transparent caret-cyan-300 text-xs font-mono leading-relaxed resize-none focus:outline-none overflow-auto"
                />
              </div>

              {/* Schema-Aware Auto-Complete Dropdown */}
              {showAutocomplete && autocompleteInfo.candidates.length > 0 && (
                <div
                  role="listbox"
                  aria-label="GraphQL schema auto-complete suggestions"
                  className="absolute z-30 left-0 right-0 top-[232px] rounded-lg bg-slate-900 border border-cyan-500/60 shadow-xl p-1.5 space-y-0.5"
                >
                  <div className="px-2 py-1 text-[10px] font-mono text-slate-400 flex items-center justify-between border-b border-slate-800">
                    <span>
                      Auto-Complete on <strong className="text-cyan-300">{autocompleteInfo.enclosingTypeName}</strong>
                    </span>
                    <span>Tab / Enter to accept · Esc</span>
                  </div>
                  {autocompleteInfo.candidates.map((cand, idx) => (
                    <button
                      key={cand.label}
                      type="button"
                      role="option"
                      aria-selected={idx === autocompleteIdx}
                      onMouseDown={(ev) => {
                        ev.preventDefault();
                        applyAutocomplete(cand);
                      }}
                      className={`w-full px-2.5 py-1.5 rounded text-left font-mono text-[11px] flex items-center justify-between gap-2 cursor-pointer ${
                        idx === autocompleteIdx
                          ? 'bg-cyan-950/70 text-cyan-200'
                          : 'text-slate-200 hover:bg-slate-800'
                      }`}
                    >
                      <span className="font-semibold">{cand.label}</span>
                      <span className="text-[10px] text-amber-300 truncate">{cand.detail}</span>
                    </button>
                  ))}
                </div>
              )}
            </div>

            <div className="lg:col-span-4 space-y-1.5">
              <label htmlFor="gql-vars-editor" className="block text-xs font-mono text-slate-300 font-semibold">
                Query Variables (JSON)
              </label>
              <textarea
                id="gql-vars-editor"
                value={variablesJson}
                onChange={(e) => setVariablesJson(e.target.value)}
                rows={9}
                spellCheck={false}
                className="w-full h-[204px] p-3 rounded-lg bg-slate-950 border border-slate-800 text-xs font-mono text-amber-200 leading-relaxed focus:outline-none focus:border-cyan-500/60 resize-none"
              />
            </div>
          </div>

          {/* Real-Time Schema Validation Bar */}
          <div
            className={`px-3.5 py-2.5 rounded-lg border text-xs flex flex-col sm:flex-row sm:items-center justify-between gap-2 ${
              validation.valid
                ? 'bg-emerald-950/30 border-emerald-800/70 text-emerald-200'
                : 'bg-amber-950/40 border-amber-700/70 text-amber-200'
            }`}
          >
            <div className="flex items-center gap-2">
              {validation.valid ? (
                <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
              ) : (
                <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0" />
              )}
              <span className="font-medium">
                {validation.valid
                  ? `Schema Valid (${validation.operationKind}) · Fields: ${validation.detectedRootFields.join(', ')}`
                  : validation.issues[0]}
              </span>
            </div>

            <span className="font-mono tabular-nums text-[11px] text-slate-300 shrink-0">
              Depth {validation.maxDepth}/8
              {latencyMs !== null ? ` · ${latencyMs}ms` : ''}
              {payloadBytes !== null ? ` · ${(payloadBytes / 1024).toFixed(1)} KB` : ''}
            </span>
          </div>

          {resultError && (
            <div className="px-3.5 py-2.5 rounded-lg bg-rose-950/40 border border-rose-800 text-xs text-rose-200 font-mono">
              Server Error: {resultError}
            </div>
          )}

          {/* Visual Query Result Renderer */}
          <div className="bg-slate-950/70 border border-slate-800 rounded-lg p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="inline-flex p-0.5 bg-slate-900 border border-slate-800 rounded-lg text-xs font-mono">
                {(
                  [
                    { id: 'table', label: 'Structured Table', Icon: Table2 },
                    { id: 'graph', label: 'Entity Graph (D3)', Icon: GitFork },
                    { id: 'json', label: 'Formatted JSON', Icon: Braces },
                  ] as const
                ).map((mode) => (
                  <button
                    key={mode.id}
                    type="button"
                    onClick={() => setResultViewMode(mode.id)}
                    className={`px-2.5 py-1 rounded-md flex items-center gap-1.5 transition-colors whitespace-nowrap cursor-pointer ${
                      resultViewMode === mode.id
                        ? 'bg-slate-800 text-cyan-300 font-semibold'
                        : 'text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    <mode.Icon className="w-3.5 h-3.5" />
                    {mode.label}
                  </button>
                ))}
              </div>

              <div className="flex items-center gap-2">
                {tabularCollections.length > 0 && (
                  <button
                    type="button"
                    onClick={handleExportCsv}
                    className="px-2.5 py-1 rounded-md bg-slate-900 hover:bg-slate-800 border border-slate-700 text-xs font-mono text-cyan-300 flex items-center gap-1.5 cursor-pointer"
                  >
                    <Download className="w-3.5 h-3.5" />
                    Export CSV
                  </button>
                )}
                <button
                  type="button"
                  onClick={handleCopyJson}
                  disabled={!resultData}
                  className="px-2.5 py-1 rounded-md bg-slate-900 hover:bg-slate-800 border border-slate-700 text-xs font-mono text-slate-300 flex items-center gap-1.5 cursor-pointer disabled:opacity-40"
                >
                  {copiedJson ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                  {copiedJson ? 'Copied' : 'Copy JSON'}
                </button>
              </div>
            </div>

            {resultViewMode === 'table' && (
              <div className="space-y-3 max-h-72 overflow-y-auto">
                {tabularCollections.length > 0 ? (
                  tabularCollections.slice(0, 2).map((col) => {
                    const headers = Object.keys(col.rows[0] || {})
                      .filter((k) => typeof col.rows[0][k] !== 'object' || col.rows[0][k] === null)
                      .slice(0, 7);
                    return (
                      <div key={col.path} className="space-y-1.5">
                        <div className="text-[11px] font-mono text-cyan-300 font-semibold">
                          {col.path} ({col.rows.length} rows)
                        </div>
                        <div className="overflow-x-auto border border-slate-800 rounded-md">
                          <table className="w-full text-left text-[11px] font-mono">
                            <thead>
                              <tr className="bg-slate-900 text-slate-400 border-b border-slate-800">
                                {headers.map((h) => (
                                  <th key={h} className="py-1.5 px-2.5 whitespace-nowrap">
                                    {h}
                                  </th>
                                ))}
                              </tr>
                            </thead>
                            <tbody className="divide-y divide-slate-800/70">
                              {col.rows.slice(0, 8).map((row, idx) => (
                                <tr key={idx} className="hover:bg-slate-900/60">
                                  {headers.map((h) => (
                                    <td
                                      key={h}
                                      className="py-1.5 px-2.5 text-slate-200 tabular-nums whitespace-nowrap max-w-[200px] truncate"
                                    >
                                      {String(row[h] ?? '—')}
                                    </td>
                                  ))}
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        </div>
                      </div>
                    );
                  })
                ) : resultData ? (
                  <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2">
                    {Object.entries(resultData).flatMap(([rootKey, rootVal]) => {
                      if (rootVal && typeof rootVal === 'object' && !Array.isArray(rootVal)) {
                        return Object.entries(rootVal as Record<string, unknown>)
                          .filter(([, v]) => typeof v !== 'object')
                          .slice(0, 12)
                          .map(([k, v]) => (
                            <div
                              key={`${rootKey}.${k}`}
                              className="p-2.5 rounded bg-slate-900 border border-slate-800 text-xs font-mono"
                            >
                              <div className="text-[10px] text-slate-500">{k}</div>
                              <div className="text-slate-100 font-semibold tabular-nums truncate mt-0.5">
                                {String(v)}
                              </div>
                            </div>
                          ));
                      }
                      return [
                        <div
                          key={rootKey}
                          className="p-2.5 rounded bg-slate-900 border border-slate-800 text-xs font-mono"
                        >
                          <div className="text-[10px] text-slate-500">{rootKey}</div>
                          <div className="text-slate-100 font-semibold truncate mt-0.5">
                            {String(rootVal)}
                          </div>
                        </div>,
                      ];
                    })}
                  </div>
                ) : (
                  <div className="text-xs text-slate-500 font-mono py-6 text-center">
                    Execute a validated query to inspect structured forensic results.
                  </div>
                )}
              </div>
            )}

            {resultViewMode === 'graph' && (
              <div ref={graphContainerRef} className="w-full min-h-[280px]" />
            )}

            {resultViewMode === 'json' && (
              <pre className="p-3 rounded-md bg-slate-900 border border-slate-800 text-[11px] font-mono text-emerald-200 overflow-auto max-h-72 leading-relaxed">
                {resultData ? JSON.stringify(resultData, null, 2) : '// No response data yet'}
              </pre>
            )}
          </div>

          {/* Query Execution History */}
          {queryHistory.length > 0 && (
            <div className="bg-slate-950/70 border border-slate-800 rounded-lg p-3 space-y-2">
              <div className="flex items-center justify-between text-[11px] font-mono text-slate-400">
                <span className="flex items-center gap-1.5 text-slate-300 font-semibold">
                  <History className="w-3.5 h-3.5 text-cyan-400" />
                  Recent Query Executions ({queryHistory.length})
                </span>
                <span>Click any run to replay</span>
              </div>
              <div className="flex flex-wrap gap-1.5">
                {queryHistory.map((item) => (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => {
                      setActivePresetId('custom');
                      setQueryText(item.query);
                      setVariablesJson(item.variablesJson);
                      void runQuery(item.query, item.variablesJson);
                    }}
                    className="px-2.5 py-1 rounded bg-slate-900 hover:bg-slate-800 border border-slate-800 text-[11px] font-mono flex items-center gap-2 transition-colors cursor-pointer"
                  >
                    <span
                      className={
                        item.status === 'OK' ? 'text-emerald-400 font-semibold' : 'text-rose-400 font-semibold'
                      }
                    >
                      {item.status}
                    </span>
                    <span className="text-slate-200 truncate max-w-[160px]">
                      {item.rootFields.join(', ') || 'query'}
                    </span>
                    <span className="text-slate-500 tabular-nums">
                      {item.latencyMs}ms · {item.executedAt}Z
                    </span>
                  </button>
                ))}
              </div>
            </div>
          )}
        </div>
      </div>
    </section>
  );
};

export const GraphqlQueryArchitect = GraphqlSchemaExplorerPlayground;
