import { useEffect, useRef, useState } from "react";
import {
  Compartment,
  EditorState,
  StateEffect,
  StateField,
} from "@codemirror/state";
import {
  Decoration,
  EditorView,
  GutterMarker,
  gutter,
  lineNumbers,
  highlightActiveLineGutter,
  keymap,
  placeholder,
} from "@codemirror/view";
import { defaultKeymap, history, historyKeymap } from "@codemirror/commands";
import {
  bracketMatching,
  defaultHighlightStyle,
  syntaxHighlighting,
  StreamLanguage,
} from "@codemirror/language";
import type { Extension } from "@codemirror/state";
import type { Finding } from "../api";
import { lineEnding } from "../source";

type Range = { start: number; end: number; selected: boolean };
const setRanges = StateEffect.define<Range[]>();
const highlights = StateField.define({
  create: () => Decoration.none,
  update(value, transaction) {
    if (transaction.docChanged) return Decoration.none;
    for (const effect of transaction.effects)
      if (effect.is(setRanges)) {
        const lines = new Map<number, boolean>();
        for (const range of effect.value)
          for (let line = range.start; line <= range.end; line++) {
            lines.set(line, (lines.get(line) ?? false) || range.selected);
          }
        return Decoration.set(
          [...lines]
            .sort(([a], [b]) => a - b)
            .filter(([line]) => line <= transaction.state.doc.lines)
            .map(([line, selected]) =>
              Decoration.line({
                class: selected
                  ? "evidence-line evidence-line-selected"
                  : "evidence-line",
              }).range(transaction.state.doc.line(line).from),
            ),
        );
      }
    return value;
  },
  provide: (field) => EditorView.decorations.from(field),
});
class EvidenceMarker extends GutterMarker {
  constructor(private selected: boolean) {
    super();
  }
  toDOM() {
    const marker = document.createElement("span");
    marker.className = this.selected
      ? "gutter-evidence gutter-evidence-selected"
      : "gutter-evidence";
    marker.setAttribute("aria-hidden", "true");
    return marker;
  }
}
const evidenceGutter = gutter({
  class: "evidence-gutter",
  lineMarker(view, line) {
    let marker: GutterMarker | null = null;
    view.state
      .field(highlights)
      .between(line.from, line.from, (_from, _to, value) => {
        marker = new EvidenceMarker(value.spec.class.includes("selected"));
      });
    return marker;
  },
  lineMarkerChange: (update) =>
    update.transactions.some((transaction) =>
      transaction.effects.some((effect) => effect.is(setRanges)),
    ),
});

async function syntax(language: string, filename: string): Promise<Extension> {
  switch (language) {
    case "python":
      return (await import("@codemirror/lang-python")).python();
    case "go":
      return (await import("@codemirror/lang-go")).go();
    case "javascript":
    case "typescript":
      return (await import("@codemirror/lang-javascript")).javascript({
        typescript: language === "typescript",
        jsx: /\.[jt]sx$/i.test(filename),
      });
    case "java":
      return (await import("@codemirror/lang-java")).java();
    case "c":
    case "cpp":
      return (await import("@codemirror/lang-cpp")).cpp();
    case "php":
      return (await import("@codemirror/lang-php")).php();
    case "ruby":
      return StreamLanguage.define(
        (await import("@codemirror/legacy-modes/mode/ruby")).ruby,
      );
    default:
      return [];
  }
}
type Props = {
  code: string;
  language: string;
  filename: string;
  revision: number;
  disabled: boolean;
  findings: Finding[];
  selected: number | null;
  onChange: (code: string, normalized: boolean) => void;
  invalid?: boolean;
};
export default function CodeEditor(props: Props) {
  const host = useRef<HTMLDivElement>(null);
  const view = useRef<EditorView | null>(null);
  const latest = useRef(props);
  latest.current = props;
  const language = useRef(new Compartment());
  const editable = useRef(new Compartment());
  const [syntaxError, setSyntaxError] = useState(false);
  useEffect(() => {
    const editor = new EditorView({
      parent: host.current!,
      state: EditorState.create({
        doc: props.code.replace(/\r\n|\r/g, "\n"),
        extensions: [
          evidenceGutter,
          lineNumbers(),
          highlightActiveLineGutter(),
          history(),
          bracketMatching(),
          keymap.of([...defaultKeymap, ...historyKeymap]),
          syntaxHighlighting(defaultHighlightStyle),
          placeholder("Paste source code here or upload a source file."),
          highlights,
          language.current.of([]),
          editable.current.of(EditorView.editable.of(!props.disabled)),
          EditorView.contentAttributes.of({
            "aria-label": "Source code",
            "aria-multiline": "true",
            "aria-describedby": "source-error source-help",
            spellcheck: "false",
            autocorrect: "off",
            autocapitalize: "off",
          }),
          EditorView.updateListener.of((update) => {
            if (!update.docChanged || latest.current.disabled) return;
            const ending = lineEnding(latest.current.code);
            latest.current.onChange(
              update.state.doc.toString().replace(/\n/g, ending ?? "\n"),
              ending === null,
            );
          }),
        ],
      }),
    });
    view.current = editor;
    return () => {
      editor.destroy();
      view.current = null;
    };
    // Revision changes only when a file replaces the document, resetting undo.
  }, [props.revision]);
  useEffect(() => {
    const editor = view.current!;
    const code = props.code.replace(/\r\n|\r/g, "\n");
    if (editor.state.doc.toString() !== code)
      editor.dispatch({
        changes: { from: 0, to: editor.state.doc.length, insert: code },
      });
  }, [props.code]);
  useEffect(() => {
    view.current?.dispatch({
      effects: editable.current.reconfigure(
        EditorView.editable.of(!props.disabled),
      ),
    });
  }, [props.disabled, props.revision]);
  useEffect(() => {
    let active = true;
    setSyntaxError(false);
    syntax(props.language, props.filename)
      .then((extension) => {
        if (active)
          view.current?.dispatch({
            effects: language.current.reconfigure(extension),
          });
      })
      .catch(() => {
        if (active) {
          setSyntaxError(true);
          view.current?.dispatch({ effects: language.current.reconfigure([]) });
        }
      });
    return () => {
      active = false;
    };
  }, [props.language, props.filename, props.revision]);
  useEffect(() => {
    view.current?.dispatch({
      effects: setRanges.of(
        props.findings.map((finding, index) => ({
          start: finding.start_line,
          end: finding.end_line,
          selected: index === props.selected,
        })),
      ),
    });
    if (props.selected !== null) {
      const editor = view.current!;
      const line = props.findings[props.selected]?.start_line;
      if (line && line <= editor.state.doc.lines) {
        editor.dispatch({
          effects: EditorView.scrollIntoView(editor.state.doc.line(line).from, {
            y: "center",
          }),
        });
        host.current?.scrollIntoView({ block: "nearest", behavior: "instant" });
      }
    }
  }, [props.findings, props.selected, props.revision]);
  useEffect(() => {
    view.current?.contentDOM.setAttribute(
      "aria-invalid",
      String(Boolean(props.invalid)),
    );
  }, [props.invalid]);
  return (
    <>
      <div
        ref={host}
        className={`code-editor${props.invalid ? " code-editor-invalid" : ""}`}
      />
      {syntaxError && (
        <p className="helper">
          Syntax coloring is unavailable. Your code can still be analyzed.
        </p>
      )}
    </>
  );
}
