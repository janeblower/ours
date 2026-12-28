import cloudflare from "@cloudflare/oxlint-config";
import { defineConfig } from "oxlint";

export default defineConfig({
  extends: [cloudflare],
  env: cloudflare.env,
  ignorePatterns: [...cloudflare.ignorePatterns],
  rules: {
    "typescript/consistent-type-definitions": ["error", "type"],
    // This UI uses SolidJS 2 rather than React: HTML attributes are lowercase
    // (`class`, `readonly`, `colspan`, `tabindex`) and component functions run once.
    "react/no-unknown-property": "off",
    "react/immutability": "off",
    "react/refs": "off",
    "react/purity": "off",
    "react/rules-of-hooks": "off",
    "react/static-components": "off",
    "react/globals": "off",
    // The DOM is read here a lot, and `instanceof` is what tells its elements apart.
    "@nkzw/no-instanceof": "off",
    // A helper stands beside the only thing that uses it, and a module is named where it is called: `nav.moved()`.
    "unicorn/consistent-function-scoping": "off",
    "import/no-namespace": "off",
  },
});
