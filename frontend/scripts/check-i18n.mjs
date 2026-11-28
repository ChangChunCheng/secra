#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';
import ts from 'typescript';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const dictionariesDir = path.resolve(__dirname, '../src/i18n/dictionaries');

const LOCALE_FILES = [
  { locale: 'en', file: 'en.ts', exportName: 'en' },
  { locale: 'zh-TW', file: 'zh-TW.ts', exportName: 'zhTW' },
  { locale: 'ja', file: 'ja.ts', exportName: 'ja' },
];

function loadDictionary(filePath, exportName) {
  const source = fs.readFileSync(filePath, 'utf8');
  const transpiled = ts.transpileModule(source, {
    compilerOptions: {
      module: ts.ModuleKind.CommonJS,
      target: ts.ScriptTarget.ES2020,
    },
    fileName: filePath,
  });

  const moduleExports = {};
  const sandbox = {
    exports: moduleExports,
    module: { exports: moduleExports },
    require: () => ({}),
  };
  vm.runInNewContext(transpiled.outputText, sandbox, { filename: filePath });
  const dict = sandbox.module.exports[exportName] ?? sandbox.exports[exportName];

  if (!dict || typeof dict !== 'object') {
    throw new Error(`Could not load export "${exportName}" from ${filePath}`);
  }
  return dict;
}

function flattenDictionary(obj, prefix = '', result = new Map()) {
  for (const [key, value] of Object.entries(obj)) {
    const fullKey = prefix ? `${prefix}.${key}` : key;
    if (value !== null && typeof value === 'object' && !Array.isArray(value)) {
      flattenDictionary(value, fullKey, result);
    } else {
      result.set(fullKey, value);
    }
  }
  return result;
}

function extractPlaceholders(value) {
  if (typeof value !== 'string') {
    return [];
  }
  const matches = value.match(/\{(\w+)\}/g) ?? [];
  return [...new Set(matches)].sort();
}

const flattenedByLocale = new Map();
const allKeys = new Set();

for (const { locale, file, exportName } of LOCALE_FILES) {
  const filePath = path.join(dictionariesDir, file);
  const dict = loadDictionary(filePath, exportName);
  const flat = flattenDictionary(dict);
  flattenedByLocale.set(locale, flat);
  for (const key of flat.keys()) {
    allKeys.add(key);
  }
}

const errors = [];
const sortedKeys = [...allKeys].sort();

for (const key of sortedKeys) {
  let referencePlaceholders = null;
  let referenceLocale = null;

  for (const { locale } of LOCALE_FILES) {
    const flat = flattenedByLocale.get(locale);
    if (!flat.has(key)) {
      errors.push(`[${locale}] Missing translation key: "${key}"`);
      continue;
    }

    const value = flat.get(key);
    if (typeof value !== 'string' || value.trim().length === 0) {
      errors.push(`[${locale}] Empty or non-string value for key: "${key}"`);
      continue;
    }

    const placeholders = extractPlaceholders(value);
    if (referencePlaceholders === null) {
      referencePlaceholders = placeholders;
      referenceLocale = locale;
    } else if (placeholders.join(',') !== referencePlaceholders.join(',')) {
      errors.push(
        `[${locale}] Placeholder mismatch for "${key}": expected [${referencePlaceholders.join(', ')}] (from ${referenceLocale}), got [${placeholders.join(', ')}]`,
      );
    }
  }
}

if (errors.length > 0) {
  console.error(`i18n parity check FAILED with ${errors.length} error(s):`);
  for (const err of errors) {
    console.error(`  - ${err}`);
  }
  process.exit(1);
}

console.log(
  `i18n parity check PASSED: ${sortedKeys.length} keys verified across ${LOCALE_FILES.map((l) => l.locale).join(', ')} with 0 missing/empty keys.`,
);
