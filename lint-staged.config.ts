import { createLintStagedConfig } from "@dnbhq/lintstaged-config";
import type { Configuration } from "lint-staged";

const config: Configuration = createLintStagedConfig({
  secrets: { enabled: false },
  // Markdownlint was removed from the project; do not call its missing CLI.
  markdown: { enabled: false },
});

export default config;
