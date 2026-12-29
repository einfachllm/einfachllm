import test from "node:test";
import assert from "node:assert/strict";
import {
  ExtensionRegistry,
  featureEnabled,
  permAllowed,
  resolveExtensionsEntry,
} from "../src/lib/extensions.ts";
import { uiExtensions } from "../src/lib/extensions.oss.ts";

const dummyFinOpsExtension = {
  id: "dummy-finops",
  navItems: [
    {
      id: "finops-reports",
      group: "nav.group.traffic",
      to: "/finops-reports",
      label: "FinOps Reports",
      description: "Enterprise chargeback and scheduled cost reports",
      icon: "usage",
      perm: "costs:read",
      feature: "finops_reporting",
      badge: "EE",
    },
    {
      id: "always-on-helper",
      group: "nav.group.overview",
      to: "/ext-helper",
      label: "Extension Helper",
      perm: "analytics:read",
    },
  ],
  routes: [
    {
      path: "/finops-reports",
      perm: "costs:read",
      feature: "finops_reporting",
      render: () => "finops-page",
    },
  ],
  slots: [
    {
      id: "finops-export-banner",
      slot: "usage.header",
      perm: "costs:read",
      feature: "finops_reporting",
      render: (props) => `export-banner:${String(props.scope ?? "all")}`,
    },
  ],
};

test("OSS stub registers no extensions", () => {
  assert.deepEqual(uiExtensions, []);
  const registry = new ExtensionRegistry(uiExtensions);
  assert.equal(registry.hasExtensions(), false);
  assert.deepEqual(registry.ids(), []);
  assert.deepEqual(registry.allNavItems(["finops_reporting"]), []);
  assert.deepEqual(registry.routesFor(["finops_reporting"]), []);
  assert.deepEqual(registry.slotsFor("usage.header", ["finops_reporting"]), []);
});

test("featureEnabled and permAllowed gate optional requirements", () => {
  assert.equal(featureEnabled(undefined, undefined), true);
  assert.equal(featureEnabled([], undefined), true);
  assert.equal(featureEnabled(undefined, "finops_reporting"), false);
  assert.equal(featureEnabled(["other"], "finops_reporting"), false);
  assert.equal(featureEnabled(["finops_reporting"], "finops_reporting"), true);

  assert.equal(permAllowed(undefined, undefined), true);
  assert.equal(permAllowed(null, "costs:read"), false);
  assert.equal(permAllowed(undefined, "costs:read"), false);
  assert.equal(permAllowed({}, "costs:read"), false);
  assert.equal(permAllowed({ "costs:read": "all" }, "costs:read"), true);
  assert.equal(permAllowed({ "audit:read": "team" }, ["costs:read", "audit:read"]), true);
  assert.equal(permAllowed({ "keys:read": "own" }, ["costs:read", "audit:read"]), false);
});

test("ExtensionRegistry filters nav items, routes, and permissioned slots", () => {
  const registry = new ExtensionRegistry([dummyFinOpsExtension]);
  assert.equal(registry.hasExtensions(), true);
  assert.deepEqual(registry.ids(), ["dummy-finops"]);

  // Without feature advertised by /admin/api/meta, feature-gated items stay hidden.
  assert.deepEqual(registry.navItemsFor("nav.group.traffic", []), []);
  assert.equal(registry.navItemsFor("nav.group.overview", []).length, 1);
  assert.deepEqual(registry.routesFor([]), []);
  assert.deepEqual(registry.slotsFor("usage.header", [], { "costs:read": "all" }), []);

  // With feature advertised, nav item and route unlock; slot also enforces perm.
  const trafficNav = registry.navItemsFor("nav.group.traffic", ["finops_reporting"]);
  assert.equal(trafficNav.length, 1);
  assert.equal(trafficNav[0].to, "/finops-reports");
  assert.equal(trafficNav[0].badge, "EE");
  assert.equal(trafficNav[0].icon, "usage");

  const routes = registry.routesFor(["finops_reporting"]);
  assert.equal(routes.length, 1);
  assert.equal(routes[0].render(), "finops-page");

  assert.deepEqual(registry.slotsFor("usage.header", ["finops_reporting"], {}), []);
  const slots = registry.slotsFor("usage.header", ["finops_reporting"], { "costs:read": "all" });
  assert.equal(slots.length, 1);
  assert.equal(slots[0].id, "finops-export-banner");
  assert.equal(slots[0].render({ scope: "org" }), "export-banner:org");
});

test("resolveExtensionsEntry normalizes default, relative, out-of-tree, and absolute paths", () => {
  assert.deepEqual(resolveExtensionsEntry("/repo/oss/frontend"), {
    entry: "/repo/oss/frontend/src/lib/extensions.oss.ts",
    entryDir: "/repo/oss/frontend/src/lib",
  });
  assert.deepEqual(
    resolveExtensionsEntry("/repo/oss/frontend", "../../ee/frontend/src/extensions.ts"),
    {
      entry: "/repo/ee/frontend/src/extensions.ts",
      entryDir: "/repo/ee/frontend/src",
    },
  );
  assert.deepEqual(resolveExtensionsEntry("/repo/oss/frontend", "/opt/ee/index.ts"), {
    entry: "/opt/ee/index.ts",
    entryDir: "/opt/ee",
  });
  assert.deepEqual(resolveExtensionsEntry("C:\\repo\\oss\\frontend", "..\\..\\ee\\index.ts"), {
    entry: "C:/repo/ee/index.ts",
    entryDir: "C:/repo/ee",
  });
});

test("ExtensionRegistry rejects duplicate extension ids", () => {
  const registry = new ExtensionRegistry([dummyFinOpsExtension]);
  assert.throws(
    () => registry.register({ id: "dummy-finops" }),
    /Duplicate UI extension id: dummy-finops/,
  );
});
