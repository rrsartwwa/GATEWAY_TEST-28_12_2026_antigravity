#!/usr/bin/env node
/**
 * Standalone contract_hash verifier (zero npm dependencies).
 * Produces the exact same SHA-256 hex digest as src/gateway/contract.py.
 *
 * Usage:
 *   node scripts/verify_contract_hash.mjs <manifest.yaml> [--verify-bundle]
 */

import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";

function normalizeText(input) {
  let text = Buffer.isBuffer(input) ? input.toString("utf8") : String(input);
  if (text.charCodeAt(0) === 0xfeff) {
    text = text.slice(1);
  }
  text = text.replace(/\r\n/g, "\n").replace(/\r/g, "\n");
  return text.normalize("NFC");
}

function compareCodePoints(a, b) {
  const as = Array.from(a);
  const bs = Array.from(b);
  const len = Math.min(as.length, bs.length);
  for (let i = 0; i < len; i += 1) {
    const ca = as[i].codePointAt(0);
    const cb = bs[i].codePointAt(0);
    if (ca !== cb) return ca - cb;
  }
  return as.length - bs.length;
}

function canonicalize(value) {
  if (value === null || typeof value === "boolean") {
    return value;
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new Error(`Non-finite number not allowed in canonical JSON: ${value}`);
    }
    return Object.is(value, -0) ? 0 : value;
  }
  if (typeof value === "string") {
    return value.normalize("NFC");
  }
  if (Array.isArray(value)) {
    return value.map(canonicalize);
  }
  if (typeof value === "object") {
    const out = {};
    const entries = Object.entries(value).map(([k, v]) => [k.normalize("NFC"), v]);
    entries.sort(([a], [b]) => compareCodePoints(a, b));
    const seen = new Set();
    for (const [k, v] of entries) {
      if (seen.has(k)) {
        throw new Error(`Duplicate key after NFC normalization: ${k}`);
      }
      seen.add(k);
      out[k] = canonicalize(v);
    }
    return out;
  }
  throw new Error(`Unsupported value type in canonical JSON: ${typeof value}`);
}

function canonicalJsonBytes(value) {
  return Buffer.from(JSON.stringify(canonicalize(value)), "utf8");
}

function sha256Hex(bytes) {
  return createHash("sha256").update(bytes).digest("hex");
}

function normalizedTextSha256(content) {
  return sha256Hex(Buffer.from(normalizeText(content), "utf8"));
}

function semanticJsonSha256(content) {
  const parsed = JSON.parse(normalizeText(content));
  return sha256Hex(canonicalJsonBytes(parsed));
}

// --- Minimal strict YAML parser for manifest files ---

function stripComment(line) {
  let inSingle = false;
  let inDouble = false;
  let escaped = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (inDouble) {
      if (escaped) {
        escaped = false;
      } else if (ch === "\\") {
        escaped = true;
      } else if (ch === '"') {
        inDouble = false;
      }
    } else if (inSingle) {
      if (ch === "'") {
        if (line[i + 1] === "'") {
          i += 1;
        } else {
          inSingle = false;
        }
      }
    } else if (ch === '"') {
      inDouble = true;
    } else if (ch === "'") {
      inSingle = true;
    } else if (ch === "#") {
      if (i === 0 || /\s/.test(line[i - 1])) {
        return line.slice(0, i);
      }
    }
  }
  return line;
}

function splitKeyValue(text) {
  let inSingle = false;
  let inDouble = false;
  let escaped = false;
  let bracketDepth = 0;
  let braceDepth = 0;
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (inDouble) {
      if (escaped) escaped = false;
      else if (ch === "\\") escaped = true;
      else if (ch === '"') inDouble = false;
    } else if (inSingle) {
      if (ch === "'") {
        if (text[i + 1] === "'") i += 1;
        else inSingle = false;
      }
    } else if (ch === '"') {
      inDouble = true;
    } else if (ch === "'") {
      inSingle = true;
    } else if (ch === "[") {
      bracketDepth += 1;
    } else if (ch === "]") {
      bracketDepth -= 1;
    } else if (ch === "{") {
      braceDepth += 1;
    } else if (ch === "}") {
      braceDepth -= 1;
    } else if (ch === ":" && bracketDepth === 0 && braceDepth === 0) {
      const next = text[i + 1];
      if (next === undefined || /\s/.test(next)) {
        return [text.slice(0, i).trim(), text.slice(i + 1).trim()];
      }
    }
  }
  return null;
}

function parseFlowSequence(str) {
  const inner = str.slice(1, -1).trim();
  if (inner === "") return [];
  return splitFlowItems(inner).map((item) => parseScalarOrFlow(item.trim()));
}

function parseFlowMapping(str) {
  const inner = str.slice(1, -1).trim();
  if (inner === "") return {};
  const obj = {};
  for (const item of splitFlowItems(inner)) {
    const kv = splitKeyValue(item.trim());
    if (!kv) {
      throw new Error(`Invalid flow mapping entry: ${item}`);
    }
    const key = String(parseScalarOrFlow(kv[0]));
    obj[key] = parseScalarOrFlow(kv[1]);
  }
  return obj;
}

function splitFlowItems(inner) {
  const items = [];
  let start = 0;
  let inSingle = false;
  let inDouble = false;
  let escaped = false;
  let depth = 0;
  for (let i = 0; i < inner.length; i += 1) {
    const ch = inner[i];
    if (inDouble) {
      if (escaped) escaped = false;
      else if (ch === "\\") escaped = true;
      else if (ch === '"') inDouble = false;
    } else if (inSingle) {
      if (ch === "'") {
        if (inner[i + 1] === "'") i += 1;
        else inSingle = false;
      }
    } else if (ch === '"') {
      inDouble = true;
    } else if (ch === "'") {
      inSingle = true;
    } else if (ch === "[" || ch === "{") {
      depth += 1;
    } else if (ch === "]" || ch === "}") {
      depth -= 1;
    } else if (ch === "," && depth === 0) {
      items.push(inner.slice(start, i));
      start = i + 1;
    }
  }
  const tail = inner.slice(start);
  if (tail.trim() !== "") {
    items.push(tail);
  }
  return items;
}

function parseDoubleQuoted(str) {
  let out = "";
  for (let i = 1; i < str.length - 1; i += 1) {
    const ch = str[i];
    if (ch !== "\\") {
      out += ch;
      continue;
    }
    i += 1;
    const esc = str[i];
    switch (esc) {
      case '"':
      case "\\":
      case "/":
        out += esc;
        break;
      case "n":
        out += "\n";
        break;
      case "r":
        out += "\r";
        break;
      case "t":
        out += "\t";
        break;
      case "b":
        out += "\b";
        break;
      case "f":
        out += "\f";
        break;
      case "0":
        out += "\0";
        break;
      case "u": {
        const hex = str.slice(i + 1, i + 5);
        out += String.fromCharCode(parseInt(hex, 16));
        i += 4;
        break;
      }
      case "U": {
        const hex = str.slice(i + 1, i + 9);
        out += String.fromCodePoint(parseInt(hex, 16));
        i += 8;
        break;
      }
      default:
        throw new Error(`Unsupported escape sequence \\${esc} in double-quoted string`);
    }
  }
  return out;
}

function parseScalarOrFlow(raw) {
  const s = raw.trim();
  if (s === "") return null;
  if (s.startsWith('"') && s.endsWith('"') && s.length >= 2) {
    return parseDoubleQuoted(s);
  }
  if (s.startsWith("'") && s.endsWith("'") && s.length >= 2) {
    return s.slice(1, -1).replace(/''/g, "'");
  }
  if (s.startsWith("[") && s.endsWith("]")) {
    return parseFlowSequence(s);
  }
  if (s.startsWith("{") && s.endsWith("}")) {
    return parseFlowMapping(s);
  }
  if (s === "null" || s === "Null" || s === "NULL" || s === "~") {
    return null;
  }
  if (s === "true" || s === "True" || s === "TRUE") {
    return true;
  }
  if (s === "false" || s === "False" || s === "FALSE") {
    return false;
  }
  if (/^[+-]?[0-9]+$/.test(s)) {
    return Number.parseInt(s, 10);
  }
  if (/^[+-]?(?:[0-9]+\.[0-9]*|\.[0-9]+)(?:[eE][+-]?[0-9]+)?$/.test(s) || /^[+-]?[0-9]+[eE][+-]?[0-9]+$/.test(s)) {
    return Number.parseFloat(s);
  }
  return s;
}

function parseYaml(rawText) {
  const text = normalizeText(rawText);
  const rawLines = text.split("\n");
  const lines = [];
  for (let i = 0; i < rawLines.length; i += 1) {
    const stripped = stripComment(rawLines[i]).replace(/\s+$/, "");
    if (stripped.trim() === "") continue;
    if (stripped.trim() === "---" || stripped.trim() === "...") continue;
    const indent = stripped.match(/^ */)[0].length;
    if (rawLines[i].slice(0, indent).includes("\t")) {
      throw new Error(`Tabs not allowed for indentation (line ${i + 1})`);
    }
    lines.push({ indent, content: stripped.slice(indent), lineNo: i + 1 });
  }

  let idx = 0;

  function parseBlock(minIndent) {
    if (idx >= lines.length) return null;
    const current = lines[idx];
    if (current.indent < minIndent) return null;
    if (current.content === "-" || current.content.startsWith("- ")) {
      return parseSequence(current.indent);
    }
    return parseMapping(current.indent);
  }

  function parseSequence(seqIndent) {
    const arr = [];
    while (idx < lines.length) {
      const line = lines[idx];
      if (line.indent < seqIndent) break;
      if (line.indent > seqIndent) {
        throw new Error(`Unexpected indentation in sequence at line ${line.lineNo}`);
      }
      if (!(line.content === "-" || line.content.startsWith("- "))) break;

      const rest = line.content === "-" ? "" : line.content.slice(2).trim();
      idx += 1;
      if (rest === "") {
        if (idx < lines.length && lines[idx].indent > seqIndent) {
          arr.push(parseBlock(lines[idx].indent));
        } else {
          arr.push(null);
        }
        continue;
      }

      const inlineKv = splitKeyValue(rest);
      if (inlineKv && !rest.startsWith("{") && !rest.startsWith("[") && !rest.startsWith('"') && !rest.startsWith("'")) {
        const obj = {};
        const key = String(parseScalarOrFlow(inlineKv[0]));
        const valStr = inlineKv[1];
        const nestedIndent = seqIndent + 2;
        if (valStr === "") {
          if (idx < lines.length && lines[idx].indent > seqIndent) {
            obj[key] = parseBlock(lines[idx].indent);
          } else {
            obj[key] = null;
          }
        } else {
          obj[key] = parseScalarOrFlow(valStr);
        }
        while (idx < lines.length && lines[idx].indent === nestedIndent) {
          const next = lines[idx];
          if (next.content === "-" || next.content.startsWith("- ")) break;
          const kv = splitKeyValue(next.content);
          if (!kv) throw new Error(`Expected mapping entry at line ${next.lineNo}`);
          const nk = String(parseScalarOrFlow(kv[0]));
          const nvStr = kv[1];
          idx += 1;
          if (nvStr === "") {
            if (idx < lines.length && lines[idx].indent > nestedIndent) {
              obj[nk] = parseBlock(lines[idx].indent);
            } else {
              obj[nk] = null;
            }
          } else {
            obj[nk] = parseScalarOrFlow(nvStr);
          }
        }
        arr.push(obj);
      } else {
        arr.push(parseScalarOrFlow(rest));
      }
    }
    return arr;
  }

  function parseMapping(mapIndent) {
    const obj = {};
    while (idx < lines.length) {
      const line = lines[idx];
      if (line.indent < mapIndent) break;
      if (line.indent > mapIndent) {
        throw new Error(`Unexpected indentation in mapping at line ${line.lineNo}`);
      }
      if (line.content === "-" || line.content.startsWith("- ")) break;
      const kv = splitKeyValue(line.content);
      if (!kv) {
        throw new Error(`Expected 'key: value' at line ${line.lineNo}: ${line.content}`);
      }
      const key = String(parseScalarOrFlow(kv[0]));
      if (Object.prototype.hasOwnProperty.call(obj, key)) {
        throw new Error(`Duplicate YAML key '${key}' at line ${line.lineNo}`);
      }
      const valStr = kv[1];
      idx += 1;
      if (valStr === "") {
        if (idx < lines.length && lines[idx].indent > mapIndent) {
          obj[key] = parseBlock(lines[idx].indent);
        } else {
          obj[key] = null;
        }
      } else {
        obj[key] = parseScalarOrFlow(valStr);
      }
    }
    return obj;
  }

  const root = parseBlock(0);
  if (idx < lines.length) {
    throw new Error(`Unexpected trailing YAML content at line ${lines[idx].lineNo}: ${lines[idx].content}`);
  }
  return root;
}

function inferRepoRoot(manifestAbsPath) {
  let dir = path.dirname(manifestAbsPath);
  while (true) {
    if (existsSync(path.join(dir, "pyproject.toml")) || existsSync(path.join(dir, ".git"))) {
      return dir;
    }
    const parent = path.dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  return path.resolve(manifestAbsPath, "..", "..", "..");
}

function requireRef(repoRoot, ref, label) {
  if (typeof ref !== "string" || ref.trim() === "") {
    throw new Error(`Missing or invalid ${label}: ${ref}`);
  }
  const resolved = path.resolve(repoRoot, ref);
  const rel = path.relative(repoRoot, resolved);
  if (rel.startsWith("..") || path.isAbsolute(rel)) {
    throw new Error(`${label} escapes repo root: ${ref}`);
  }
  if (!existsSync(resolved)) {
    throw new Error(`Referenced ${label} file not found: ${ref}`);
  }
  return resolved;
}

function verifyBundle(manifestAbsPath, manifest, computedHash) {
  const repoRoot = inferRepoRoot(manifestAbsPath);

  const templatePath = requireRef(repoRoot, manifest.prompt?.template_ref, "prompt.template_ref");
  const templateHash = normalizedTextSha256(readFileSync(templatePath));
  if (templateHash !== manifest.prompt?.template_sha256) {
    throw new Error(
      `prompt.template_sha256 mismatch: expected ${manifest.prompt?.template_sha256}, got ${templateHash}`,
    );
  }

  const schemaPath = requireRef(repoRoot, manifest.prompt?.output_schema_ref, "prompt.output_schema_ref");
  const schemaHash = semanticJsonSha256(readFileSync(schemaPath));
  if (schemaHash !== manifest.prompt?.output_schema_sha256) {
    throw new Error(
      `prompt.output_schema_sha256 mismatch: expected ${manifest.prompt?.output_schema_sha256}, got ${schemaHash}`,
    );
  }

  const destPath = requireRef(repoRoot, manifest.model_policy?.destination_ref, "model_policy.destination_ref");
  const destHash = normalizedTextSha256(readFileSync(destPath));
  if (destHash !== manifest.model_policy?.destination_sha256) {
    throw new Error(
      `model_policy.destination_sha256 mismatch: expected ${manifest.model_policy?.destination_sha256}, got ${destHash}`,
    );
  }

  const datasets = manifest.evals?.datasets;
  if (!datasets || typeof datasets !== "object") {
    throw new Error("Manifest missing evals.datasets");
  }
  for (const [name, entry] of Object.entries(datasets)) {
    const dsPath = requireRef(repoRoot, entry?.ref, `evals.datasets.${name}.ref`);
    const dsHash = normalizedTextSha256(readFileSync(dsPath));
    if (dsHash !== entry?.sha256) {
      throw new Error(
        `evals.datasets.${name}.sha256 mismatch: expected ${entry?.sha256}, got ${dsHash}`,
      );
    }
  }

  const bundleFile = path.join(path.dirname(manifestAbsPath), "bundle.sha256");
  if (existsSync(bundleFile)) {
    const expected = readFileSync(bundleFile, "utf8").trim();
    if (expected !== computedHash) {
      throw new Error(`bundle.sha256 mismatch: expected ${expected}, got ${computedHash}`);
    }
  }
}

function main() {
  const args = process.argv.slice(2);
  if (args.length === 0 || args.includes("-h") || args.includes("--help")) {
    console.error("Usage: node scripts/verify_contract_hash.mjs <manifest.yaml> [--verify-bundle]");
    process.exit(args.length === 0 ? 2 : 0);
  }

  const manifestArg = args.find((a) => !a.startsWith("-"));
  if (!manifestArg) {
    console.error("Error: missing manifest path");
    process.exit(2);
  }

  const shouldVerifyBundle = args.includes("--verify-bundle");
  const manifestAbsPath = path.resolve(manifestArg);
  const manifest = parseYaml(readFileSync(manifestAbsPath));
  if (!manifest || typeof manifest !== "object" || Array.isArray(manifest)) {
    throw new Error(`Manifest root must be a mapping: ${manifestArg}`);
  }

  const hash = sha256Hex(canonicalJsonBytes(manifest));
  if (shouldVerifyBundle) {
    verifyBundle(manifestAbsPath, manifest, hash);
  }
  process.stdout.write(`${hash}\n`);
}

main();
