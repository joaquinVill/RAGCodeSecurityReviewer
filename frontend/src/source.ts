export const extensions: Record<string, string[]> = {
  python: [".py"],
  go: [".go"],
  javascript: [".js", ".mjs", ".cjs", ".jsx"],
  typescript: [".ts", ".mts", ".cts", ".tsx"],
  java: [".java"],
  c: [".c", ".h"],
  cpp: [".cpp", ".cc", ".cxx", ".hpp", ".hh", ".hxx", ".h"],
  php: [".php"],
  ruby: [".rb"],
};
export const byteLength = (text: string) =>
  new TextEncoder().encode(text).byteLength;
export function sourceLines(code: string): string[] {
  const lines = code.split(/\r\n|\n|\r/);
  if (lines.at(-1) === "") lines.pop();
  return lines;
}
export function lineEnding(code: string): string | null {
  const endings = new Set(code.match(/\r\n|\n|\r/g));
  return endings.size > 1 ? null : ([...endings][0] ?? "\n");
}
export function extensionMatches(name: string, language: string) {
  return (
    language ? (extensions[language] ?? []) : Object.values(extensions).flat()
  ).some((extension) => name.toLowerCase().endsWith(extension));
}
export function validateSource(
  code: string,
  maximum: number,
): string | undefined {
  if (!code.trim())
    return "Paste code or upload a source file before analyzing.";
  if (code.includes("\0"))
    return "Source code must be text without null characters.";
  if (byteLength(code) > maximum)
    return `Code exceeds the ${maximum.toLocaleString()}-byte limit. Remove code or choose a smaller file.`;
}
export async function readSourceFile(
  file: File,
  maximum: number,
  language: string,
): Promise<string> {
  if (!extensionMatches(file.name, language)) {
    throw new Error(
      `Choose a source file${language ? ` for ${language}` : ""}. Accepted extensions: ${(language ? (extensions[language] ?? []) : [...new Set(Object.values(extensions).flat())]).join(", ")}.`,
    );
  }
  if (file.size > maximum)
    throw new Error(
      `File exceeds the ${maximum.toLocaleString()}-byte limit. Choose a smaller file.`,
    );
  let code: string;
  try {
    code = new TextDecoder("utf-8", { fatal: true }).decode(
      await file.arrayBuffer(),
    );
  } catch {
    throw new Error(
      "The file could not be read as UTF-8 text. Choose a UTF-8 source file.",
    );
  }
  const error = validateSource(code, maximum);
  if (error) throw new Error(error);
  return code;
}
