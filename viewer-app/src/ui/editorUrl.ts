import type { Evidence } from "../types/bundle";

export const ALLOWED_EDITOR_URL_SCHEMES = new Set([
  "vscode",
  "vscode-insiders",
  "cursor",
  "idea",
  "jetbrains",
  "zed",
  "subl",
  "http",
  "https",
  "file",
]);

const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;
const URL_SCHEME_RE = /^([A-Za-z][A-Za-z0-9+.-]*):/;

function hasAllowedEditorScheme(url: string): boolean {
  if (CONTROL_CHAR_RE.test(url)) return false;
  const match = URL_SCHEME_RE.exec(url);
  if (!match) return false;
  return ALLOWED_EDITOR_URL_SCHEMES.has(match[1].toLowerCase());
}

export function resolveAbsPath(relFile: string): string {
  const cleanRel = relFile.replace(/^\/+/, "");
  if (typeof window === "undefined" || window.location?.protocol !== "file:") {
    return relFile;
  }
  let pathname: string;
  try {
    pathname = decodeURIComponent(window.location.pathname || "");
  } catch {
    pathname = window.location.pathname || "";
  }
  const match = /^(.*)\/docs\/[^/]+\.html$/i.exec(pathname);
  if (!match) {
    return relFile;
  }
  let root = match[1];
  if (/^\/[A-Za-z]:\//.test(root)) {
    root = root.slice(1);
  }
  return root ? `${root.replace(/\/+$/, "")}/${cleanRel}` : `/${cleanRel}`;
}

export function buildEditorHref(
  ev: Pick<Evidence, "file" | "line">,
  template?: string,
): string | null {
  if (!template) return null;
  const trimmed = template.trim();
  if (!trimmed || !hasAllowedEditorScheme(trimmed)) return null;
  const absPath = resolveAbsPath(ev.file);
  const href = trimmed.replaceAll(/\{(abs_path|file|line)\}/g, (token) => {
    if (token === "{line}") return String(ev.line);
    if (token === "{abs_path}") return absPath;
    return ev.file;
  });
  if (!hasAllowedEditorScheme(href)) return null;
  return href;
}
