import parser from "@typescript-eslint/parser";
import typescript from "@typescript-eslint/eslint-plugin";

const nodeAssert = new Set(["node:assert", "node:assert/strict"]);

function importedAssertion(scope, name) {
  for (let current = scope; current; current = current.upper) {
    const binding = current.set.get(name);
    if (!binding) continue;
    if (binding.defs.length !== 1) return false;
    const definition = binding.defs[0];
    if (definition.type !== "ImportBinding" || !nodeAssert.has(definition.parent.source.value)) {
      return false;
    }
    return definition.node.type === "ImportDefaultSpecifier" ||
      (definition.node.type === "ImportSpecifier" && definition.node.imported.name === "ok");
  }
  return false;
}

const knotfox = {
  rules: {
    "assert-always-true": {
      meta: { schema: [] },
      create(context) {
        return {
          CallExpression(node) {
            if (node.arguments[0]?.type !== "Literal" || node.arguments[0].value !== true) return;
            const identifier = node.callee;
            if (identifier.type !== "Identifier") return;
            if (importedAssertion(context.sourceCode.getScope(node), identifier.name)) {
              context.report({ node, message: "The assertion condition is the literal true." });
            }
          },
        };
      },
    },
  },
};

export default [
  {
    files: ["**/*.{js,jsx,mjs,cjs}"],
    languageOptions: { parserOptions: { ecmaFeatures: { jsx: true } } },
    plugins: { knotfox },
    rules: { "no-unused-vars": "error", "knotfox/assert-always-true": "error" },
  },
  {
    files: ["**/*.{ts,tsx,mts,cts}"],
    languageOptions: { parser, parserOptions: { project: false } },
    plugins: { "@typescript-eslint": typescript, knotfox },
    rules: { "@typescript-eslint/no-unused-vars": "error", "knotfox/assert-always-true": "error" },
  },
];
