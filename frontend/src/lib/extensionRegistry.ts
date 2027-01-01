import { uiExtensions } from "@einfachllm-extensions";
import { ExtensionRegistry } from "./extensions";

// Single shared UI extension registry instantiated from `@einfachllm-extensions`.
export const extensionRegistry = new ExtensionRegistry(uiExtensions);
