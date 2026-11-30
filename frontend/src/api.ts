import { sourceLines } from "./source";

export type Capabilities = {
  status: "ok" | "degraded";
  max_code_bytes: number;
  supported_languages: { value: string; label: string }[];
};
export type Finding = {
  cwe_id: string;
  title: string;
  start_line: number;
  end_line: number;
  evidence: string;
  explanation: string;
  suggested_fix: string;
  source_url: string;
  verification_status: "potential_unverified";
  evidence_ids: string[];
};
export type Report = {
  is_vulnerable: boolean;
  findings: Finding[];
  notice?: string;
  analysis_metadata?: Record<string, unknown>;
};
export type Diagnostics = {
  stage?: string;
  reason_code?: string;
  field?: string;
  finding_index?: number;
  citation_correction_attempted?: boolean;
};
export class AnalysisFailure extends Error {
  constructor(
    public code: string,
    message: string,
    public diagnostics: Diagnostics = {},
    public retryAt = 0,
  ) {
    super(message);
  }
}
const object = (value: unknown): value is Record<string, unknown> =>
  value !== null && typeof value === "object" && !Array.isArray(value);
const text = (value: unknown): value is string =>
  typeof value === "string" && value.trim().length > 0;
const supportedCwes = [
  "CWE-22",
  "CWE-78",
  "CWE-89",
  "CWE-94",
  "CWE-502",
  "CWE-798",
];
const protocolError = () =>
  new AnalysisFailure(
    "INVALID_REPORT",
    "The service returned an invalid report. No assessment is available.",
  );

export function parseCapabilities(value: unknown): Capabilities {
  if (
    !object(value) ||
    !["ok", "degraded"].includes(String(value.status)) ||
    !Number.isSafeInteger(value.max_code_bytes) ||
    Number(value.max_code_bytes) <= 0 ||
    !Array.isArray(value.supported_languages) ||
    !value.supported_languages.length ||
    !value.supported_languages.every(
      (item) => object(item) && text(item.value) && text(item.label),
    ) ||
    new Set(value.supported_languages.map((item) => item.value)).size !==
      value.supported_languages.length
  ) {
    throw new AnalysisFailure(
      "INVALID_CONFIG",
      "The service did not provide valid input limits and languages. Check the backend version, then retry connection.",
    );
  }
  return value as Capabilities;
}
export function mitreUrl(id: string, url: string): boolean {
  try {
    const parsed = new URL(url);
    return (
      parsed.protocol === "https:" &&
      parsed.hostname === "cwe.mitre.org" &&
      !parsed.port &&
      !parsed.username &&
      !parsed.password &&
      !parsed.search &&
      !parsed.hash &&
      /^CWE-\d+$/.test(id) &&
      parsed.pathname === `/data/definitions/${id.slice(4)}.html`
    );
  } catch {
    return false;
  }
}
export function parseReport(value: unknown, code?: string): Report {
  if (
    !object(value) ||
    typeof value.is_vulnerable !== "boolean" ||
    !Array.isArray(value.findings) ||
    value.findings.length > 12 ||
    value.is_vulnerable !== value.findings.length > 0
  )
    throw protocolError();
  const lines = code === undefined ? undefined : sourceLines(code);
  for (const finding of value.findings) {
    if (
      !object(finding) ||
      ![
        "cwe_id",
        "title",
        "evidence",
        "explanation",
        "suggested_fix",
        "source_url",
      ].every((key) => text(finding[key])) ||
      !supportedCwes.includes(String(finding.cwe_id)) ||
      !String(finding.title).startsWith("Potential ") ||
      finding.verification_status !== "potential_unverified" ||
      !Number.isInteger(finding.start_line) ||
      !Number.isInteger(finding.end_line) ||
      Number(finding.start_line) < 1 ||
      Number(finding.end_line) < Number(finding.start_line) ||
      (lines && Number(finding.end_line) > lines.length) ||
      !Array.isArray(finding.evidence_ids) ||
      !finding.evidence_ids.length ||
      !finding.evidence_ids.every(text) ||
      !mitreUrl(String(finding.cwe_id), String(finding.source_url))
    )
      throw protocolError();
  }
  return {
    is_vulnerable: value.is_vulnerable,
    findings: value.findings as Finding[],
    notice: text(value.notice) ? value.notice : undefined,
    analysis_metadata: object(value.analysis_metadata)
      ? value.analysis_metadata
      : undefined,
  };
}
export const errorMessages: Record<string, string> = {
  CONNECTION:
    "Could not connect to the local analysis service. Check that the backend is running, then try again.",
  BROWSER_TIMEOUT:
    "The browser stopped waiting for analysis. The local service may still be working. Check the service before trying again.",
  OLLAMA_TIMEOUT:
    "Local analysis timed out. Try a smaller snippet or check the local model service.",
  CODE_TOO_LARGE:
    "The submitted code exceeds the service limit. Use a smaller snippet.",
  REQUEST_TOO_LARGE:
    "The submitted request exceeds the service limit. Use a smaller snippet.",
  CONTEXT_LIMIT:
    "The code and reference material exceed the model’s context budget. Analyze a smaller snippet.",
  INVALID_MODEL_OUTPUT:
    "The model response could not be validated. No assessment is available. Review the details or try again.",
  INSUFFICIENT_EVIDENCE:
    "The model could not support an assessment. No security conclusion is available.",
  ANALYSIS_BUSY:
    "Another local analysis is running. Wait for it to finish, then try again.",
  OLLAMA_UNAVAILABLE:
    "The local model service is unavailable. Check that Ollama is running, then try again.",
  MODEL_UNAVAILABLE:
    "A configured local model is unavailable. Check the downloaded Ollama models, then try again.",
  RAG_UNAVAILABLE:
    "CWE reference retrieval is unavailable. Check the local reference setup, then try again.",
  RETRIEVAL_FAILED:
    "CWE reference retrieval failed. Check the local reference setup, then try again.",
  MODEL_CHANGED:
    "The local model changed during analysis. Keep the model configuration stable and try again.",
};
export async function request(
  path: string,
  signal: AbortSignal,
  body?: unknown,
  method = body === undefined ? 'GET' : 'POST',
  key?: string,
): Promise<unknown> {
  let response: Response;
  try {
    response = await fetch(path, {
      signal,
      method,
      cache: "no-store",
      ...(body === undefined
        ? {}
        : {
            method: "POST",
            headers: { "Content-Type": "application/json", ...(key ? { "Idempotency-Key": key } : {}) },
            body: JSON.stringify(body),
          }),
    });
  } catch (error) {
    if (signal.aborted) throw error;
    throw new AnalysisFailure("CONNECTION", errorMessages.CONNECTION);
  }
  if (response.status === 204) return undefined;
  let value: unknown;
  try {
    value = await response.json();
  } catch {
    throw protocolError();
  }
  if (!response.ok) {
    const data = object(value) && object(value.error) ? value.error : {};
    const code = text(data.code) ? data.code : `HTTP_${response.status}`;
    const diagnostics: Diagnostics = {};
    for (const key of ["stage", "reason_code", "field"] as const)
      if (text(data[key])) diagnostics[key] = data[key];
    if (Number.isInteger(data.finding_index) && Number(data.finding_index) >= 0)
      diagnostics.finding_index = Number(data.finding_index);
    if (typeof data.citation_correction_attempted === "boolean")
      diagnostics.citation_correction_attempted =
        data.citation_correction_attempted;
    const retry = response.headers.get("Retry-After");
    const retryAt = retry
      ? /^\d+$/.test(retry)
        ? Date.now() + Number(retry) * 1000
        : Date.parse(retry)
      : 0;
    throw new AnalysisFailure(
      code,
      errorMessages[code] ??
        (text(data.message)
          ? data.message
          : "The analysis service could not complete this request. No assessment is available."),
      diagnostics,
      Number.isFinite(retryAt) ? retryAt : 0,
    );
  }
  return value;
}
export async function getCapabilities(signal: AbortSignal) {
  return parseCapabilities(await request("/api/health", signal));
}
export async function analyze(
  language: string,
  code: string,
  signal: AbortSignal,
) {
  return parseReport(
    await request("/api/analyze", signal, { language, code }),
    code,
  );
}
const configuredTimeout = Number(
  import.meta.env.VITE_ANALYSIS_TIMEOUT_MS ?? 3600000,
);
if (
  !Number.isSafeInteger(configuredTimeout) ||
  configuredTimeout <= 0 ||
  configuredTimeout > 2147483647
)
  throw new Error(
    "VITE_ANALYSIS_TIMEOUT_MS must be an integer between 1 and 2147483647.",
  );
export const analysisTimeout = configuredTimeout;
