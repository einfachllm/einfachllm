import { useQuery } from "@tanstack/react-query";
import { Fragment } from "react";
import { api } from "../api";
import { extensionRegistry } from "../lib/extensionRegistry";

/** Renders any extension components registered for `name` whose feature flag
 *  is advertised by `GET /admin/api/meta` and whose optional permission is
 *  held by the signed-in session. Renders nothing in OSS builds. */
export function ExtensionSlot({
  name,
  props = {},
}: {
  name: string;
  props?: Record<string, unknown>;
}) {
  const session = useQuery({ queryKey: ["session"], queryFn: api.session });
  const meta = useQuery({
    queryKey: ["meta"],
    queryFn: api.meta,
    staleTime: Infinity,
    enabled: Boolean(session.data?.authenticated),
  });
  const entries = extensionRegistry.slotsFor(
    name,
    meta.data?.features,
    session.data?.permissions,
  );
  if (entries.length === 0) return null;
  return (
    <>
      {entries.map((entry, idx) => (
        <Fragment key={entry.id ?? `${name}-${idx}`}>{entry.render(props)}</Fragment>
      ))}
    </>
  );
}
