import type { UiExtension } from "./extensions";

// OSS builds ship with no out-of-tree UI extensions.
//
// Out-of-tree wrapper builds point `EINFACHLLM_EXTENSIONS_ENTRY` at their own
// entry module exporting `uiExtensions: UiExtension[]`, and should extend
// `frontend/tsconfig.json` with a matching `paths["@einfachllm-extensions"]`
// override so `tsc` type-checks the extension entry alongside OSS code.
export const uiExtensions: UiExtension[] = [];
