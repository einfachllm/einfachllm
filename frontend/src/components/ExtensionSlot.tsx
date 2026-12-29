import { useQuery } from "@tanstack/react-query";
import { uiExtensions } from "@einfachllm-extensions";
import { Fragment } from "react";
import { api } from "../api";
import { ExtensionRegistry } from "../lib/extensions";

const registry = new ExtensionRegistry(uiExtensions);

/** Renders any extension components registered for `name` whose feature flag
 *  is advertised by `GET /admin/api/meta`. Renders nothing in OSS builds. */
export function ExtensionSlot({
  name,
  props = {},
}: {
  name: string;
  props?: Record<string, unknown>;
}) {
  const meta = useQuery({ queryKey: ["meta"], queryFn: api.meta });
  const entries = registry.slotsFor(name, meta.data?.features);
  if (entries.length === 0) return null;
  return (
    <>
      {entries.map((entry, idx) => (
        <Fragment key={`${name}-${idx}`}>{entry.render(props)}</Fragment>
      ))}
    </>
  );
}
