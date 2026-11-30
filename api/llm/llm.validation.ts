import { CWE_IDS } from '../../retrieval/retriever.ts';
import type { SearchResult } from '../../retrieval/retriever.ts';
import { ApiError } from '../errors.ts';
import type { AnalysisStage } from '../errors.ts';
import { isDeepStrictEqual } from 'node:util';

export interface Finding {
  cwe_id: string;
  title: string;
  start_line: number;
  end_line: number;
  explanation: string;
  suggested_fix: string;
  source_url: string;
  verification_status: 'potential_unverified';
  evidence: string;
  evidence_ids: string[];
}
export interface SecurityReport { is_vulnerable: boolean; findings: Finding[] }

const string = (maxLength = 3000) => ({ type: 'string', minLength: 1, maxLength });
export const INITIAL_SCHEMA = {
  type: 'object', additionalProperties: false, required: ['security_descriptions'],
  properties: { security_descriptions: { type: 'array', maxItems: 6, items: string(800) } },
};
export const REPORT_SCHEMA = {
  type: 'object', additionalProperties: false,
  required: ['assessment_status', 'is_vulnerable', 'findings'],
  properties: {
    assessment_status: { type: 'string', enum: ['complete', 'insufficient_evidence'] },
    is_vulnerable: { type: 'boolean' },
    findings: {
      type: 'array', maxItems: 12,
      items: {
        type: 'object', additionalProperties: false,
        required: ['cwe_id', 'title', 'start_line', 'end_line', 'explanation', 'suggested_fix',
          'source_url', 'verification_status', 'evidence', 'evidence_ids'],
        properties: {
          cwe_id: { type: 'string', enum: CWE_IDS }, title: string(200),
          start_line: { type: 'integer', minimum: 1 }, end_line: { type: 'integer', minimum: 1 },
          explanation: string(), suggested_fix: string(), source_url: string(200),
          verification_status: { type: 'string', const: 'potential_unverified' },
          evidence: string(), evidence_ids: { type: 'array', minItems: 1, maxItems: 3,
            uniqueItems: true, items: { type: 'string', enum: CWE_IDS } },
        },
      },
    },
  },
};

function object(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}
function invalid(stage: AnalysisStage, reason_code: string, field: string, finding_index?: number): never {
  throw new ApiError(502, 'INVALID_MODEL_OUTPUT', 'The model returned an invalid or unsupported report. No assessment was returned.',
    { stage, reason_code, field, ...(finding_index === undefined ? {} : { finding_index }) });
}
function keys(value: Record<string, unknown>, expected: string[]): boolean {
  return Object.keys(value).length === expected.length && expected.every(k => Object.hasOwn(value, k));
}
function boundedText(value: unknown, limit = 3000): value is string {
  return typeof value === 'string' && value.trim().length > 0 && value.length <= limit;
}

export function validateInitial(value: unknown): string[] {
  const stage = 'initial_analysis';
  if (!object(value)) invalid(stage, 'INITIAL_NOT_OBJECT', '$');
  if (!keys(value, ['security_descriptions'])) invalid(stage, 'INITIAL_FIELDS_MISMATCH', '$');
  if (!Array.isArray(value.security_descriptions)) invalid(stage, 'DESCRIPTIONS_NOT_ARRAY', 'security_descriptions');
  if (value.security_descriptions.length > 6) invalid(stage, 'TOO_MANY_DESCRIPTIONS', 'security_descriptions');
  for (const description of value.security_descriptions) {
    if (!boundedText(description, 800)) invalid(stage, 'INVALID_DESCRIPTION', 'security_descriptions');
    if (/CWE-\d+/i.test(description)) invalid(stage, 'CWE_ID_IN_INITIAL_ANALYSIS', 'security_descriptions');
  }
  return value.security_descriptions as string[];
}

export function sourceLines(code: string): string[] {
  const lines = code.split(/\r\n|\n|\r/);
  if (lines.at(-1) === '') lines.pop();
  return lines;
}

export function validateCitationCorrection(previous: unknown, corrected: unknown): void {
  // A repair cannot drop/reorder findings, turn a failure into "safe", change a
  // CWE or explanation, or replace source citations. Only code citation fields vary.
  function claims(value: unknown) {
    if (!object(value) || !Array.isArray(value.findings) || !value.findings.every(object)) {
      invalid('final_analysis', 'CITATION_CORRECTION_CHANGED_REPORT', '$');
    }
    return { ...value, findings: value.findings.map(finding => {
      const { start_line, end_line, evidence, ...unchanged } = finding;
      return unchanged;
    }) };
  }
  if (!isDeepStrictEqual(claims(previous), claims(corrected))) {
    invalid('final_analysis', 'CITATION_CORRECTION_CHANGED_REPORT', '$');
  }
}

export function validateReport(value: unknown, code: string, retrieved: SearchResult[]): SecurityReport {
  const stage = 'final_analysis';
  if (!object(value)) invalid(stage, 'REPORT_NOT_OBJECT', '$');
  if (!keys(value, ['assessment_status', 'is_vulnerable', 'findings'])) invalid(stage, 'REPORT_FIELDS_MISMATCH', '$');
  if (!['complete', 'insufficient_evidence'].includes(String(value.assessment_status))) invalid(stage, 'INVALID_ASSESSMENT_STATUS', 'assessment_status');
  if (typeof value.is_vulnerable !== 'boolean') invalid(stage, 'INVALID_VULNERABILITY_FLAG', 'is_vulnerable');
  if (!Array.isArray(value.findings)) invalid(stage, 'FINDINGS_NOT_ARRAY', 'findings');
  if (value.findings.length > 12) invalid(stage, 'TOO_MANY_FINDINGS', 'findings');
  if (value.assessment_status === 'insufficient_evidence') {
    throw new ApiError(422, 'INSUFFICIENT_EVIDENCE', 'The model could not produce an adequately supported assessment. This is not a safe-code result.',
      { stage, reason_code: 'MODEL_REPORTED_INSUFFICIENT_EVIDENCE', field: 'assessment_status' });
  }
  if (value.is_vulnerable !== (value.findings.length > 0)) invalid(stage, 'FINDINGS_FLAG_MISMATCH', 'is_vulnerable');
  const lines = sourceLines(code);
  const expectedKeys = REPORT_SCHEMA.properties.findings.items.required;
  const seen = new Set<string>();
  for (const [index, finding] of value.findings.entries()) {
    function fail(reason: string, field: string): never { return invalid(stage, reason, field, index); }
    if (!object(finding)) fail('FINDING_NOT_OBJECT', 'findings');
    if (!keys(finding, expectedKeys)) fail('FINDING_FIELDS_MISMATCH', 'findings');
    if (typeof finding.cwe_id !== 'string' || !CWE_IDS.includes(finding.cwe_id)) fail('UNSUPPORTED_CWE_ID', 'cwe_id');
    if (!boundedText(finding.title, 200)) fail('INVALID_TITLE', 'title');
    if (!finding.title.startsWith('Potential ')) fail('TITLE_PREFIX_MISMATCH', 'title');
    if (!boundedText(finding.explanation)) fail('INVALID_EXPLANATION', 'explanation');
    if (!boundedText(finding.suggested_fix)) fail('INVALID_SUGGESTED_FIX', 'suggested_fix');
    if (!boundedText(finding.evidence)) fail('INVALID_EVIDENCE_TEXT', 'evidence');
    if (finding.verification_status !== 'potential_unverified') fail('INVALID_VERIFICATION_STATUS', 'verification_status');
    if (typeof finding.start_line !== 'number' || !Number.isInteger(finding.start_line)) fail('INVALID_LINE_NUMBER', 'start_line');
    if (typeof finding.end_line !== 'number' || !Number.isInteger(finding.end_line)) fail('INVALID_LINE_NUMBER', 'end_line');
    if (finding.start_line < 1 || finding.end_line < finding.start_line || finding.end_line > lines.length) fail('INVALID_LINE_RANGE', 'start_line/end_line');
    if (!Array.isArray(finding.evidence_ids) || finding.evidence_ids.length < 1 || finding.evidence_ids.length > 3 ||
      new Set(finding.evidence_ids).size !== finding.evidence_ids.length) fail('INVALID_EVIDENCE_IDS', 'evidence_ids');
    const source = retrieved.find(d => d.cwe_id === finding.cwe_id);
    if (!source) fail('CWE_NOT_RETRIEVED', 'cwe_id');
    if (finding.source_url !== source.source_url) fail('SOURCE_URL_MISMATCH', 'source_url');
    if (!finding.evidence_ids.includes(source.document_id)) fail('MISSING_CWE_EVIDENCE_REFERENCE', 'evidence_ids');
    if (!finding.evidence_ids.every(id => typeof id === 'string' && retrieved.some(d => d.document_id === id))) fail('EVIDENCE_REFERENCE_NOT_RETRIEVED', 'evidence_ids');
    const quotedLines = finding.evidence.split(/\r\n|\n|\r/).join('\n');
    const span = lines.slice(finding.start_line - 1, finding.end_line).join('\n');
    if (!span.includes(quotedLines)) fail('EVIDENCE_NOT_IN_LINE_RANGE', 'evidence');
    // An exact quote must reach the declared first and last lines, not just occur somewhere in a broad span.
    const quoteStart = span.indexOf(quotedLines);
    if (span.slice(0, quoteStart).includes('\n') ||
      span.slice(quoteStart + quotedLines.length).includes('\n')) fail('EVIDENCE_LINE_RANGE_MISMATCH', 'evidence');
    const identity = `${finding.cwe_id}:${finding.start_line}:${finding.end_line}`;
    if (seen.has(identity)) fail('DUPLICATE_FINDING', 'findings');
    seen.add(identity);
  }
  return { is_vulnerable: value.is_vulnerable, findings: value.findings as unknown as Finding[] };
}
