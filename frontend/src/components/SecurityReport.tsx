import type { AnalysisFailure, Finding, Report } from "../api";
import { mitreUrl } from "../api";
import AnalysisError from "./AnalysisError";

export const reviewNotice =
  "Potential findings are unverified. Suggested fixes require developer review. No findings does not establish that code is secure.";
function FindingArticle({
  finding,
  selected,
  onSelect,
}: {
  finding: Finding;
  selected: boolean;
  onSelect?: () => void;
}) {
  const range =
    finding.start_line === finding.end_line
      ? `line ${finding.start_line}`
      : `lines ${finding.start_line}–${finding.end_line}`;
  return (
    <article className={`finding${selected ? " finding-selected" : ""}`}>
      <div className="finding-meta">
        <span className="cwe-label">{finding.cwe_id}</span>
        <span className="potential-label">Potential · Unverified</span>
      </div>
      <h3>{finding.title}</h3>
      {onSelect ? (
        <button type="button" className="line-link" onClick={onSelect} aria-pressed={selected}>
          View {range}
          <span aria-hidden="true"> ↗</span>
        </button>
      ) : <p>{range}</p>}
      <h4>Code evidence</h4>
      <pre className="evidence">
        <code>{finding.evidence}</code>
      </pre>
      <h4>Why this may be a weakness</h4>
      <p>{finding.explanation}</p>
      <h4>Suggested fix</h4>
      <p>{finding.suggested_fix}</p>
      <p className="fix-notice">Review and test this suggestion before use.</p>
      <a
        href={finding.source_url}
        target="_blank"
        rel="noopener noreferrer"
        referrerPolicy="no-referrer"
      >
        Read {finding.cwe_id} on MITRE
        <span className="sr-only"> (opens in a new tab)</span>{" "}
        <span aria-hidden="true">↗</span>
      </a>
    </article>
  );
}
export default function SecurityReport({
  report,
  busy,
  error,
  selected,
  onSelect,
  changed,
}: {
  report: Report | null;
  busy: boolean;
  error: AnalysisFailure | null;
  selected: number | null;
  onSelect?: (index: number) => void;
  changed: boolean;
}) {
  const metadata = report?.analysis_metadata;
  return (
    <section
      className="glass report-panel"
      aria-labelledby="report-title"
      aria-busy={busy}
    >
      <div className="panel-heading">
        <div>
          <h2 id="report-title">Security report</h2>
          <p className="helper">Evidence, explanation, and next steps.</p>
        </div>
      </div>
      {error ? (
        <AnalysisError error={error} />
      ) : busy ? (
        <div className="report-empty">
          <span className="loading-orbit" aria-hidden="true" />
          <h3>Reviewing your code</h3>
          <p>Local analysis may take several minutes. Keep this page open.</p>
          <p className="helper">
            The report will appear when analysis finishes.
          </p>
        </div>
      ) : !report ? (
        <div className="report-empty">
          <div className="empty-illustration" aria-hidden="true">
            <span />
            <span />
            <span />
            <i />
          </div>
          <h3>
            {changed
              ? "Ready for another review"
              : "A closer look at your code"}
          </h3>
          <p>
            {changed
              ? "Code changed. Analyze again to update the report."
              : "Your report will appear here after analysis."}
          </p>
          <p className="helper">
            Each potential finding will point back to its source lines and a
            MITRE CWE reference.
          </p>
        </div>
      ) : (
        <>
          <div
            className={`report-summary ${report.findings.length ? "summary-findings" : ""}`}
          >
            <span className="summary-mark" aria-hidden="true">
              {report.findings.length ? "!" : "○"}
            </span>
            <div>
              <h3>
                {report.findings.length
                  ? `${report.findings.length} potential finding${report.findings.length === 1 ? "" : "s"}`
                  : "No potential findings identified."}
              </h3>
              {!report.findings.length && (
                <p>
                  This analysis did not identify a supported weakness in the
                  submitted code. This does not establish that the code is
                  secure.
                </p>
              )}
              <p className="helper">{report.notice ?? reviewNotice}</p>
            </div>
          </div>
          {report.findings.map((finding, index) => (
            <FindingArticle
              key={`${finding.cwe_id}:${finding.start_line}:${index}`}
              finding={finding}
              selected={selected === index}
              onSelect={onSelect && (() => onSelect(index))}
            />
          ))}
          {metadata && (
            <details className="analysis-details">
              <summary>Analysis details</summary>
              <dl>
                {[
                  ["language", "Language"],
                  ["analysis_model", "Analysis model"],
                  ["prompt_version", "Prompt version"],
                ].map(
                  ([key, label]) =>
                    typeof metadata[key] === "string" && (
                      <div key={key}>
                        <dt>{label}</dt>
                        <dd>{String(metadata[key])}</dd>
                      </div>
                    ),
                )}
              </dl>
              {Array.isArray(metadata.retrieved_documents) && (
                <>
                  <h4>Retrieved CWE references</h4>
                  <ul>
                    {metadata.retrieved_documents.map((document, index) => {
                      if (!document || typeof document !== "object")
                        return null;
                      const item = document as Record<string, unknown>;
                      if (
                        typeof item.cwe_id !== "string" ||
                        typeof item.source_url !== "string" ||
                        !mitreUrl(item.cwe_id, item.source_url)
                      )
                        return null;
                      return (
                        <li key={index}>
                          <a
                            href={item.source_url}
                            target="_blank"
                            rel="noopener noreferrer"
                            referrerPolicy="no-referrer"
                          >
                            {item.cwe_id} on MITRE
                            <span className="sr-only">
                              {" "}
                              (opens in a new tab)
                            </span>
                          </a>
                        </li>
                      );
                    })}
                  </ul>
                  <p className="helper">
                    Retrieved relevance is not proof of a vulnerability.
                  </p>
                </>
              )}
            </details>
          )}
        </>
      )}
    </section>
  );
}
