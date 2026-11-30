import { lazy, Suspense, useEffect, useRef, useState } from "react";
import type { FormEvent } from "react";
import {
  analyze,
  analysisTimeout,
  AnalysisFailure,
  getCapabilities,
} from "./api";
import type { Capabilities, Report } from "./api";
import {
  byteLength,
  extensionMatches,
  extensions,
  readSourceFile,
  validateSource,
} from "./source";
import SecurityReport, { reviewNotice } from "./components/SecurityReport";

const noFindings: Report["findings"] = [];
const CodeEditor = lazy(() => import("./components/CodeEditor"));
export default function App() {
  const [capabilities, setCapabilities] = useState<Capabilities | null>(null);
  const [connectionError, setConnectionError] = useState("");
  const [connectionAttempt, setConnectionAttempt] = useState(0);
  const [code, setCode] = useState("");
  const [language, setLanguage] = useState("");
  const [filename, setFilename] = useState("");
  const [edited, setEdited] = useState(false);
  const [revision, setRevision] = useState(0);
  const [inputError, setInputError] = useState("");
  const [languageError, setLanguageError] = useState("");
  const [pendingFile, setPendingFile] = useState<File | null>(null);
  const [busy, setBusy] = useState(false);
  const [report, setReport] = useState<Report | null>(null);
  const [error, setError] = useState<AnalysisFailure | null>(null);
  const [selected, setSelected] = useState<number | null>(null);
  const [changed, setChanged] = useState(false);
  const [announcement, setAnnouncement] = useState("");
  const [retrySeconds, setRetrySeconds] = useState(0);
  const [reading, setReading] = useState(false);
  const select = useRef<HTMLSelectElement>(null);
  const fileInput = useRef<HTMLInputElement>(null);
  const request = useRef<AbortController | null>(null);
  const inFlight = useRef(false);
  const fileRead = useRef(0);
  const mounted = useRef(true);
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
      request.current?.abort();
      fileRead.current++;
    };
  }, []);
  useEffect(() => {
    const controller = new AbortController();
    let active = true;
    const timeout = setTimeout(() => controller.abort(), 10000);
    setConnectionError("");
    getCapabilities(controller.signal)
      .then((value) => {
        if (!controller.signal.aborted) setCapabilities(value);
      })
      .catch((cause) => {
        if (active)
          setConnectionError(
            controller.signal.aborted
              ? "The analysis service did not respond in time. Check the backend, then retry connection."
              : cause.message,
          );
      })
      .finally(() => clearTimeout(timeout));
    return () => {
      active = false;
      controller.abort();
      clearTimeout(timeout);
    };
  }, [connectionAttempt]);
  useEffect(() => {
    if (!error?.retryAt) {
      setRetrySeconds(0);
      return;
    }
    const tick = () =>
      setRetrySeconds(
        Math.max(0, Math.ceil((error.retryAt - Date.now()) / 1000)),
      );
    tick();
    const timer = setInterval(tick, 1000);
    return () => clearInterval(timer);
  }, [error]);
  const invalidate = () => {
    if (report) setChanged(true);
    setReport(null);
    setError(null);
    setSelected(null);
    setAnnouncement("");
  };
  const sourceChanged = (value: string, normalized: boolean) => {
    invalidate();
    setCode(value);
    setEdited(Boolean(filename));
    setInputError("");
    if (normalized)
      setAnnouncement(
        "Mixed line endings were normalized to LF after editing.",
      );
  };
  async function upload(file: File) {
    if (!capabilities || inFlight.current) return;
    const identity = ++fileRead.current;
    setReading(true);
    setInputError("");
    try {
      const contents = await readSourceFile(
        file,
        capabilities.max_code_bytes,
        language,
      );
      if (!mounted.current || fileRead.current !== identity) return;
      invalidate();
      setCode(contents);
      setFilename(file.name);
      setEdited(false);
      setRevision((value) => value + 1);
      setAnnouncement(
        `${file.name} loaded.${language ? "" : " Select a language before analyzing."}`,
      );
    } catch (cause) {
      if (mounted.current && fileRead.current === identity)
        setInputError((cause as Error).message);
    } finally {
      if (mounted.current && fileRead.current === identity) setReading(false);
    }
  }
  async function submit(event: FormEvent) {
    event.preventDefault();
    if (inFlight.current || !capabilities || reading || retrySeconds > 0)
      return;
    const validLanguage = capabilities.supported_languages.some(
      (item) => item.value === language,
    );
    setLanguageError(
      validLanguage ? "" : "Select a language before analyzing.",
    );
    const invalid =
      validateSource(code, capabilities.max_code_bytes) ??
      (filename && !extensionMatches(filename, language) && validLanguage
        ? "The uploaded filename does not match this language. Select the matching language or replace the file."
        : undefined);
    setInputError(invalid ?? "");
    if (!validLanguage) {
      select.current?.focus();
      return;
    }
    if (invalid) {
      document.querySelector<HTMLElement>(".cm-content")?.focus();
      return;
    }
    inFlight.current = true;
    setBusy(true);
    setReport(null);
    setError(null);
    setSelected(null);
    setPendingFile(null);
    setChanged(false);
    setAnnouncement("Analyzing code. Local analysis may take several minutes.");
    const snapshot = { language, code };
    const controller = new AbortController();
    request.current = controller;
    const timeout = setTimeout(() => controller.abort(), analysisTimeout);
    try {
      const result = await analyze(
        snapshot.language,
        snapshot.code,
        controller.signal,
      );
      if (mounted.current && request.current === controller) {
        setReport(result);
        setAnnouncement(
          result.findings.length
            ? `Analysis complete. ${result.findings.length} potential findings.`
            : "Analysis complete. No potential findings identified.",
        );
      }
    } catch (cause) {
      if (mounted.current && request.current === controller) {
        const failure = controller.signal.aborted
          ? new AnalysisFailure(
              "BROWSER_TIMEOUT",
              "The browser stopped waiting for analysis. The local service may still be working. Check the service before trying again.",
            )
          : cause instanceof AnalysisFailure
            ? cause
            : new AnalysisFailure(
                "UNKNOWN",
                "Analysis could not complete. No assessment is available.",
              );
        setError(failure);
        setAnnouncement("Analysis did not return an assessment.");
      }
    } finally {
      clearTimeout(timeout);
      if (mounted.current && request.current === controller) {
        inFlight.current = false;
        setBusy(false);
        request.current = null;
      }
    }
  }
  const bytes = byteLength(code);
  const overLimit = capabilities && bytes > capabilities.max_code_bytes;
  const locked = busy || reading;
  const languageLabel = capabilities?.supported_languages.find(
    (item) => item.value === language,
  )?.label;
  return (
    <main className="app-shell">
      <header className="app-header">
        <a className="brand" href="/" aria-label="Security Reviewer home">
          <span className="brand-mark" aria-hidden="true">{`{ }`}</span>
          <span>Security Reviewer</span>
        </a>
        <span className="local-badge">
          <span
            className={`connection-dot ${capabilities?.status === "ok" ? "ready" : ""}`}
          />
          {capabilities?.status === "ok"
            ? "Local service ready"
            : capabilities
              ? "Local service unavailable"
              : "Connecting to the analysis service"}
        </span>
      </header>
      <div className="page-intro">
        <h1>A clearer view of your code.</h1>
        <p>
          Review source code for potential weaknesses, with evidence you can
          follow.
        </p>
      </div>
      {(connectionError || capabilities?.status === "degraded") && (
        <div className="connection-notice" role="status">
          <p>
            {connectionError ||
              "The inference service or CWE references are unavailable. You can prepare your code while the service recovers."}
          </p>
          <button
            type="button"
            className="quiet-button"
            onClick={() => setConnectionAttempt((value) => value + 1)}
          >
            Retry connection
          </button>
        </div>
      )}
      <div className="workspace">
        <section className="glass source-panel" aria-labelledby="source-title">
          <div className="panel-heading">
            <div>
              <h2 id="source-title">Source code</h2>
              <p className="helper">Paste a snippet or bring a source file.</p>
            </div>
          </div>
          <form onSubmit={submit} noValidate>
            <div className="input-toolbar">
              <div className="language-control">
                <label htmlFor="language">Language</label>
                <select
                  id="language"
                  ref={select}
                  required
                  value={language}
                  disabled={locked || !capabilities}
                  aria-invalid={Boolean(languageError)}
                  aria-describedby="language-error"
                  onChange={(event) => {
                    invalidate();
                    setLanguage(event.target.value);
                    setLanguageError("");
                  }}
                >
                  <option value="">Select language</option>
                  {capabilities?.supported_languages.map((item) => (
                    <option key={item.value} value={item.value}>
                      {item.label}
                    </option>
                  ))}
                </select>
              </div>
              <div className="upload-control">
                <button
                  className="upload-button"
                  type="button"
                  disabled={locked || !capabilities}
                  onClick={() => fileInput.current?.click()}
                >
                  <span aria-hidden="true">↑</span> Upload source file
                </button>
                <input
                  aria-label="Upload source file"
                  className="sr-only"
                  type="file"
                  disabled={locked || !capabilities}
                  ref={fileInput}
                  tabIndex={-1}
                  accept={(language
                    ? (extensions[language] ?? [])
                    : [...new Set(Object.values(extensions).flat())]
                  ).join(",")}
                  onChange={(event) => {
                    const file = event.target.files?.[0];
                    event.target.value = "";
                    if (!file) return;
                    if (code.trim()) setPendingFile(file);
                    else void upload(file);
                  }}
                />
              </div>
            </div>
            <p id="language-error" className="field-error">
              {languageError}
            </p>
            {pendingFile && (
              <div
                className="replace-notice"
                role="group"
                aria-label="Replace current source"
              >
                <p>Replace the current code with {pendingFile.name}?</p>
                <button
                  type="button"
                  className="quiet-button"
                  onClick={() => {
                    void upload(pendingFile);
                    setPendingFile(null);
                  }}
                >
                  Replace code
                </button>
                <button
                  type="button"
                  className="quiet-button"
                  onClick={() => setPendingFile(null)}
                >
                  Cancel
                </button>
              </div>
            )}
            <div className="editor-bar">
              <span>
                {filename || "Untitled source"}
                {edited && <span className="edited-marker"> · Edited</span>}
              </span>
              <span>{languageLabel || "Plain text"}</span>
            </div>
            <Suspense
              fallback={<p className="editor-loading">Loading code editor…</p>}
            >
              <CodeEditor
                code={code}
                language={language}
                filename={filename}
                revision={revision}
                disabled={locked}
                onChange={sourceChanged}
                findings={report?.findings ?? noFindings}
                selected={selected}
                invalid={Boolean(inputError || overLimit)}
              />
            </Suspense>
            <div className="editor-footer">
              <span id="source-help">
                Indentation and line breaks preserved
              </span>
              <span
                className={overLimit ? "byte-count over-limit" : "byte-count"}
              >
                {bytes.toLocaleString()} /{" "}
                {capabilities
                  ? capabilities.max_code_bytes.toLocaleString()
                  : "…"}{" "}
                bytes
              </span>
            </div>
            <p
              id="source-error"
              className="field-error"
              role={inputError ? "alert" : undefined}
            >
              {inputError ||
                (overLimit
                  ? `Code exceeds the ${capabilities.max_code_bytes.toLocaleString()}-byte limit.`
                  : "")}
            </p>
            <div className="submit-row">
              <button
                className="analyze-button"
                type="submit"
                disabled={
                  locked ||
                  !capabilities ||
                  Boolean(connectionError) ||
                  retrySeconds > 0
                }
              >
                {busy ? (
                  <>
                    <span className="button-spinner" aria-hidden="true" />
                    Analyzing…
                  </>
                ) : reading ? (
                  "Reading file…"
                ) : retrySeconds > 0 ? (
                  `Try again in ${retrySeconds}s`
                ) : (
                  <>
                    Analyze code<span aria-hidden="true">↗</span>
                  </>
                )}
              </button>
              <p className="timing-notice">
                Local analysis may take several minutes.
                {busy && " Keep this page open."}
              </p>
            </div>
            <p className="privacy-note">
              <span aria-hidden="true">⌁</span>{" "}
              Code is sent to your local analysis service and is not executed.
            </p>
          </form>
        </section>
        <SecurityReport
          report={report}
          busy={busy}
          error={error}
          selected={selected}
          changed={changed}
          onSelect={code ? (index) => {
            setSelected(index);
            const finding = report!.findings[index];
            setAnnouncement(
              `Selected ${finding.cwe_id}, lines ${finding.start_line} to ${finding.end_line}.`,
            );
          } : undefined}
        />
      </div>
      <footer className="app-footer">
        <p>Built for careful review, with MITRE CWE references.</p>
        <p>{reviewNotice}</p>
      </footer>
      <div className="sr-only" role="status" aria-live="polite">
        {announcement}
      </div>
    </main>
  );
}
