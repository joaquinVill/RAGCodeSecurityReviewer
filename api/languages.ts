// Dropdown values and prompt labels share one allowlist. Accepted input languages
// are not a claim of benchmarked detection accuracy for each language.
export const LANGUAGES = {
  python: 'Python',
  go: 'Go',
  javascript: 'JavaScript',
  typescript: 'TypeScript',
  java: 'Java',
  c: 'C',
  cpp: 'C++',
  php: 'PHP',
  ruby: 'Ruby',
} as const;

export type Language = keyof typeof LANGUAGES;
