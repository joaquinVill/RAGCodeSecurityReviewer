import { AnalysisFailure } from "../api";
const stages: Record<string, string> = {
  input_validation: "Input validation",
  retrieval_setup: "Reference setup",
  initial_analysis: "Initial code review",
  retrieval: "CWE reference retrieval",
  final_analysis: "Final report generation",
};
export default function AnalysisError({ error }: { error: AnalysisFailure }) {
  const details = error.diagnostics;
  return (
    <div className="analysis-error" role="alert">
      <span className="status-symbol" aria-hidden="true">
        !
      </span>
      <h3>
        {error.code === "INSUFFICIENT_EVIDENCE"
          ? "Analysis inconclusive"
          : "Analysis failed"}
      </h3>
      <p>{error.message}</p>
      <p className="helper">
        Your source code is still here. No security assessment was returned.
      </p>
      {details.stage && (
        <p className="failure-stage">
          Stage: {stages[details.stage] ?? details.stage}
        </p>
      )}
      <details>
        <summary>Technical details</summary>
        <dl>
          <dt>Error code</dt>
          <dd>
            <code>{error.code}</code>
          </dd>
          {details.stage && (
            <>
              <dt>Stage</dt>
              <dd>
                <code>{details.stage}</code>
              </dd>
            </>
          )}
          {details.reason_code && (
            <>
              <dt>Reason code</dt>
              <dd>
                <code>{details.reason_code}</code>
              </dd>
            </>
          )}
          {details.field && (
            <>
              <dt>Field</dt>
              <dd>
                <code>{details.field}</code>
              </dd>
            </>
          )}
          {details.finding_index !== undefined && (
            <>
              <dt>Finding</dt>
              <dd>
                {details.finding_index + 1} (index {details.finding_index})
              </dd>
            </>
          )}
          {details.citation_correction_attempted !== undefined && (
            <>
              <dt>Citation correction attempted</dt>
              <dd>{details.citation_correction_attempted ? "Yes" : "No"}</dd>
            </>
          )}
        </dl>
      </details>
    </div>
  );
}
