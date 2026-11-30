export type AnalysisStage = 'input_validation' | 'retrieval_setup' | 'initial_analysis' | 'retrieval' | 'final_analysis';
export interface ErrorDiagnostics {
  stage?: AnalysisStage;
  reason_code?: string;
  field?: string;
  finding_index?: number;
  citation_correction_attempted?: boolean;
}

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly diagnostics: ErrorDiagnostics;
  constructor(status: number, code: string, message: string, diagnostics: ErrorDiagnostics = {}) {
    super(message);
    this.status = status;
    this.code = code;
    this.diagnostics = diagnostics;
  }
}
