#!/usr/bin/env node
/**
 * Security-focused static lint for cryptographic and key-management code.
 *
 * This is deliberately narrow: TypeScript's strict compiler checks remain the
 * general type/language gate; this lint adds AST checks for dangerous dynamic
 * execution, insecure randomness, and unsafe TypeScript escape hatches in
 * security-critical modules.
 */
import { readFile } from "node:fs/promises";
import ts from "typescript";

const CRITICAL_FILES = [
  "src/majik-key.ts",
  "src/core/crypto/crypto-provider.ts",
  "src/core/crypto/constants.ts",
  "src/core/keys/key-store.ts",
  "src/core/keys/keypair-validator.ts",
  "src/core/keys/key-impls.ts",
  "src/core/keys/registry.ts",
];

const errors = [];

function propertyPath(expression) {
  if (ts.isIdentifier(expression)) return expression.text;
  if (ts.isPropertyAccessExpression(expression)) {
    const prefix = propertyPath(expression.expression);
    return prefix ? `${prefix}.${expression.name.text}` : expression.name.text;
  }
  if (ts.isElementAccessExpression(expression) && expression.argumentExpression &&
      ts.isStringLiteral(expression.argumentExpression)) {
    const prefix = propertyPath(expression.expression);
    return prefix ? `${prefix}[${expression.argumentExpression.text}]` : undefined;
  }
  return undefined;
}

function report(file, source, node, message) {
  const point = source.getLineAndCharacterOfPosition(node.getStart(source));
  errors.push(`${file}:${point.line + 1}:${point.character + 1} ${message}`);
}

for (const file of CRITICAL_FILES) {
  let text;
  try {
    text = await readFile(file, "utf8");
  } catch (error) {
    errors.push(`${file}: unable to read security-critical source: ${String(error)}`);
    continue;
  }

  if (/^\s*\/\/\s*@ts-(?:ignore|nocheck)\b/m.test(text)) {
    errors.push(`${file}: TypeScript suppression directives are not allowed in security-critical source`);
  }

  const source = ts.createSourceFile(
    file,
    text,
    ts.ScriptTarget.Latest,
    true,
    ts.ScriptKind.TS,
  );

  function visit(node) {
    if (ts.isCallExpression(node)) {
      const path = propertyPath(node.expression);
      if (path === "eval" || path?.endsWith(".eval")) {
        report(file, source, node, "dynamic eval execution is prohibited");
      }
      if (path === "Math.random") {
        report(file, source, node, "Math.random() is not cryptographically secure");
      }
    }

    if (ts.isNewExpression(node)) {
      const path = propertyPath(node.expression);
      if (path === "Function" || path?.endsWith(".Function")) {
        report(file, source, node, "dynamic Function construction is prohibited");
      }
    }

    if (
      (file.startsWith("src/core/crypto/") || file.startsWith("src/core/keys/")) &&
      ts.isAsExpression(node) &&
      node.type.kind === ts.SyntaxKind.AnyKeyword
    ) {
      report(file, source, node, "explicit 'as any' casts are prohibited in crypto/key primitives");
    }

    ts.forEachChild(node, visit);
  }

  visit(source);
}

if (errors.length > 0) {
  process.stderr.write("Security lint failed:\n" + errors.map((error) => `  - ${error}`).join("\n") + "\n");
  process.exitCode = 1;
} else {
  process.stdout.write(`Security lint passed (${CRITICAL_FILES.length} critical modules checked).\n`);
}
