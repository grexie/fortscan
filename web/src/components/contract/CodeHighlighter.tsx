import React, { useMemo } from "react";

type TokenKind =
  | "plain"
  | "comment"
  | "natspec"
  | "doccode"
  | "keyword"
  | "type"
  | "typename"
  | "builtin"
  | "fn"
  | "string"
  | "number"
  | "operator";

interface Token {
  kind: TokenKind;
  text: string;
}

const FORLICA_KEYWORDS = new Set([
  "pragma",
  "forlica",
  "solidity",
  "import",
  "from",
  "as",
  "contract",
  "interface",
  "library",
  "abstract",
  "is",
  "struct",
  "enum",
  "event",
  "error",
  "modifier",
  "function",
  "constructor",
  "fallback",
  "receive",
  "shielded",
  "circuit",
  "witness",
  "mapping",
  "storage",
  "memory",
  "calldata",
  "public",
  "private",
  "internal",
  "external",
  "view",
  "pure",
  "payable",
  "virtual",
  "override",
  "immutable",
  "constant",
  "indexed",
  "anonymous",
  "returns",
  "return",
  "require",
  "assert",
  "revert",
  "emit",
  "if",
  "else",
  "for",
  "while",
  "do",
  "break",
  "continue",
  "unchecked",
  "assembly",
  "let",
  "switch",
  "case",
  "default",
  "delete",
  "new",
  "try",
  "catch",
  "using",
  "type",
]);

const RUST_KEYWORDS = new Set([
  "pub",
  "fn",
  "let",
  "mut",
  "const",
  "static",
  "struct",
  "enum",
  "impl",
  "trait",
  "type",
  "mod",
  "use",
  "as",
  "in",
  "if",
  "else",
  "match",
  "for",
  "while",
  "loop",
  "break",
  "continue",
  "return",
  "where",
  "unsafe",
  "extern",
  "crate",
  "super",
  "self",
  "async",
  "await",
  "ref",
  "move",
]);

const BUILTIN_TYPES = new Set([
  "bool",
  "string",
  "address",
  "tag32",
  "felt",
  "bytes",
  "uint",
  "int",
  "u8",
  "u16",
  "u32",
  "u64",
  "u128",
  "i8",
  "i16",
  "i32",
  "i64",
  "i128",
  "usize",
  "isize",
  "void",
]);

const BUILTIN_GLOBALS = new Set([
  "msg",
  "block",
  "tx",
  "abi",
  "this",
  "super",
  "custody",
  "keccak256",
  "sha256",
  "sha3",
  "poseidon2",
  "ecrecover",
  "addmod",
  "mulmod",
  "gasleft",
]);

const LITERAL_BOOLS = new Set(["true", "false", "null", "None", "Some", "Ok", "Err"]);

function isSizedPrimitiveType(ident: string): boolean {
  if (BUILTIN_TYPES.has(ident)) return true;
  if (/^u?int(8|16|24|32|40|48|56|64|72|80|88|96|104|112|120|128|136|144|152|160|168|176|184|192|200|208|216|224|232|240|248|256)$/.test(ident)) {
    return true;
  }
  if (/^bytes([1-9]|[12][0-9]|3[0-2])$/.test(ident)) {
    return true;
  }
  return false;
}

function isIdentStart(ch: string): boolean {
  const c = ch.charCodeAt(0);
  return (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 95 || c === 36;
}

function isIdentPart(ch: string): boolean {
  const c = ch.charCodeAt(0);
  return isIdentStart(ch) || (c >= 48 && c <= 57);
}

function tokenizeCommentText(text: string): Token[] {
  // Highlight NatSpec @tags and inline `code` spans inside comments
  const tokens: Token[] = [];
  const re = /(@[a-zA-Z][a-zA-Z0-9:_-]*|`[^`\n]+`)/g;
  let last = 0;
  let m: RegExpExecArray | null;
  while ((m = re.exec(text)) !== null) {
    if (m.index > last) {
      tokens.push({ kind: "comment", text: text.slice(last, m.index) });
    }
    const match = m[0];
    tokens.push({
      kind: match.startsWith("@") ? "natspec" : "doccode",
      text: match,
    });
    last = m.index + match.length;
  }
  if (last < text.length) {
    tokens.push({ kind: "comment", text: text.slice(last) });
  }
  return tokens;
}

function tokenizeSource(code: string, ext: string): Token[][] {
  const isRust = ext === "rs";
  const isJson = ext === "json";
  const keywords = isRust ? RUST_KEYWORDS : FORLICA_KEYWORDS;

  const flat: Token[] = [];
  const n = code.length;
  let i = 0;

  while (i < n) {
    const ch = code[i];
    const next = i + 1 < n ? code[i + 1] : "";

    // Line comment
    if (!isJson && ch === "/" && next === "/") {
      const end = code.indexOf("\n", i);
      const slice = end === -1 ? code.slice(i) : code.slice(i, end);
      flat.push(...tokenizeCommentText(slice));
      i = end === -1 ? n : end;
      continue;
    }

    // Block comment
    if (!isJson && ch === "/" && next === "*") {
      const endIdx = code.indexOf("*/", i + 2);
      const end = endIdx === -1 ? n : endIdx + 2;
      flat.push(...tokenizeCommentText(code.slice(i, end)));
      i = end;
      continue;
    }

    // String literal
    if (ch === '"' || (!isJson && !isRust && ch === "'")) {
      const quote = ch;
      let j = i + 1;
      while (j < n && code[j] !== quote && code[j] !== "\n") {
        if (code[j] === "\\" && j + 1 < n) j += 2;
        else j++;
      }
      if (j < n && code[j] === quote) j++;
      const strText = code.slice(i, j);
      if (isJson) {
        // Distinguish JSON object keys ("key":) from string values
        let k = j;
        while (k < n && (code[k] === " " || code[k] === "\t")) k++;
        flat.push({ kind: code[k] === ":" ? "fn" : "string", text: strText });
      } else {
        flat.push({ kind: "string", text: strText });
      }
      i = j;
      continue;
    }

    // Number literal (hex 0x... or decimal with underscores / scientific / units)
    if (
      (ch >= "0" && ch <= "9") &&
      (i === 0 || !isIdentPart(code[i - 1]))
    ) {
      let j = i;
      if (ch === "0" && (next === "x" || next === "X")) {
        j += 2;
        while (j < n && /[0-9a-fA-F_]/.test(code[j])) j++;
      } else {
        while (j < n && /[0-9_]/.test(code[j])) j++;
        if (j < n && code[j] === "." && j + 1 < n && /[0-9]/.test(code[j + 1])) {
          j++;
          while (j < n && /[0-9_]/.test(code[j])) j++;
        }
        if (j < n && (code[j] === "e" || code[j] === "E")) {
          j++;
          if (j < n && (code[j] === "+" || code[j] === "-")) j++;
          while (j < n && /[0-9_]/.test(code[j])) j++;
        }
      }
      flat.push({ kind: "number", text: code.slice(i, j) });
      i = j;
      continue;
    }

    // Identifier / Keyword / Type / Function name
    if (isIdentStart(ch)) {
      let j = i + 1;
      while (j < n && isIdentPart(code[j])) j++;
      const word = code.slice(i, j);

      // Peek ahead for function invocation/definition `ident(`
      let k = j;
      while (k < n && (code[k] === " " || code[k] === "\t")) k++;
      const followedByParen = k < n && code[k] === "(";

      let kind: TokenKind = "plain";
      if (LITERAL_BOOLS.has(word)) {
        kind = "number";
      } else if (!isJson && keywords.has(word)) {
        kind = "keyword";
      } else if (!isJson && isSizedPrimitiveType(word)) {
        kind = "type";
      } else if (!isJson && BUILTIN_GLOBALS.has(word)) {
        kind = "builtin";
      } else if (!isJson && followedByParen) {
        kind = "fn";
      } else if (
        !isJson &&
        (/^I[A-Z]{2,}[0-9]*$/.test(word) ||
          (word.length >= 2 &&
            word[0] >= "A" &&
            word[0] <= "Z" &&
            /[a-z]/.test(word)))
      ) {
        kind = "typename";
      } else if (!isJson && /^[A-Z][A-Z0-9_]{2,}$/.test(word)) {
        kind = "builtin";
      }
      flat.push({ kind, text: word });
      i = j;
      continue;
    }

    // Multi-char operators / arrows / punctuation
    if ("=<>!+-*/%&|^~?:".includes(ch)) {
      let j = i + 1;
      if (j < n && "=>&|+-*/".includes(code[j])) j++;
      flat.push({ kind: "operator", text: code.slice(i, j) });
      i = j;
      continue;
    }

    // Plain character / whitespace / newline
    let j = i + 1;
    while (
      j < n &&
      !isIdentStart(code[j]) &&
      !(code[j] >= "0" && code[j] <= "9") &&
      code[j] !== '"' &&
      code[j] !== "'" &&
      code[j] !== "/" &&
      !"=<>!+-*/%&|^~?:".includes(code[j])
    ) {
      j++;
    }
    flat.push({ kind: "plain", text: code.slice(i, j) });
    i = j;
  }

  // Split flat tokens into per-line arrays for clean line-number rendering
  const lines: Token[][] = [[]];
  for (const tok of flat) {
    if (!tok.text.includes("\n")) {
      lines[lines.length - 1].push(tok);
      continue;
    }
    const parts = tok.text.split("\n");
    for (let p = 0; p < parts.length; p++) {
      if (p > 0) lines.push([]);
      if (parts[p].length > 0) {
        lines[lines.length - 1].push({ kind: tok.kind, text: parts[p] });
      }
    }
  }
  return lines;
}

const KIND_CLASS: Record<TokenKind, string> = {
  plain: "text-[#E6EDF3]",
  comment: "italic text-[#8B949E]",
  natspec: "italic font-medium text-[#D2A8FF]",
  doccode: "not-italic text-[#A5D6FF]",
  keyword: "text-[#FF7B72]",
  type: "text-[#FFA657]",
  typename: "text-[#FFA657]",
  builtin: "text-[#79C0FF]",
  fn: "text-[#D2A8FF]",
  string: "text-[#A5D6FF]",
  number: "text-[#79C0FF]",
  operator: "text-[#C9D1D9]",
};

export const CodeHighlighter: React.FC<{
  code: string;
  filename: string;
}> = ({ code, filename }) => {
  const ext = useMemo(() => {
    const clean = filename.trim().toLowerCase();
    const dot = clean.lastIndexOf(".");
    return dot >= 0 ? clean.slice(dot + 1) : "for";
  }, [filename]);

  const lines = useMemo(() => tokenizeSource(code, ext), [code, ext]);
  const gutterWidth = Math.max(3, String(lines.length).length);

  return (
    <div className="max-h-[580px] overflow-auto bg-[#0F1117] py-3 font-mono text-[12px] leading-[1.6] text-[#E6EDF3]">
      <table className="w-full border-collapse">
        <tbody>
          {lines.map((lineTokens, idx) => (
            <tr key={idx} className="hover:bg-[#161B22]/70">
              <td
                className="select-none pr-4 pl-4 text-right align-top text-[11px] text-[#484F58]"
                style={{ width: `${gutterWidth + 2.5}ch` }}
              >
                {idx + 1}
              </td>
              <td className="whitespace-pre pr-4 align-top">
                {lineTokens.length === 0 ? (
                  "\n"
                ) : (
                  lineTokens.map((t, ti) =>
                    t.kind === "plain" ? (
                      <React.Fragment key={ti}>{t.text}</React.Fragment>
                    ) : (
                      <span key={ti} className={KIND_CLASS[t.kind]}>
                        {t.text}
                      </span>
                    )
                  )
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
};
