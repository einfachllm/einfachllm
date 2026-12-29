import test from "node:test";
import assert from "node:assert/strict";
import { ExtensionRegistry, featureEnabled } from "../src/lib/extensions.ts";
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
      slot: "usage.header",
      feature: "finops_reporting",
      render: (props) => `export-banner:${String(props.scope ?? "all")}`,
    },
  ],
};

test("OSS stub registers no extensions", () => {
  assert.deepEqual(uiExtensions, []);
  const registry = new ExtensionRegistry(uiExtensions);
  assert.deepEqual(registry.ids(), []);
  assert.deepEqual(registry.allNavItems(["finops_reporting"]), []);
  assert.deepEqual(registry.routesFor(["finops_reporting"]), []);
  assert.deepEqual(registry.slotsFor("usage.header", ["finops_reporting"]), []);
});

test("featureEnabled gates optional feature requirements", () => {
  assert.equal(featureEnabled(undefined, undefined), true);
  assert.equal(featureEnabled([], undefined), true);
  assert.equal(featureEnabled(undefined, "finops_reporting"), false);
  assert.equal(featureEnabled(["other"], "finops_reporting"), false);
  assert.equal(featureEnabled(["finops_reporting"], "finops_reporting"), true);
});

test("ExtensionRegistry filters nav items, routes, and slots by active features", () => {
  const registry = new ExtensionRegistry([dummyFinOpsExtension]);
  assert.deepEqual(registry.ids(), ["dummy-finops"]);

  // Without feature advertised by /admin/api/meta, feature-gated items stay hidden.
  assert.deepEqual(
    registry.navItemsFor("nav.group.traffic", []),
    [],
  );
  assert.equal(registry.navItemsFor("nav.group.overview", []).length, 1);
  assert.deepEqual(registry.routesFor([]), []);
  assert.deepEqual(registry.slotsFor("usage.header", []), []);

  // With feature advertised, nav item, route, and slot are unlocked.
  const trafficNav = registry.navItemsFor("nav.group.traffic", ["finops_reporting"]);
  assert.equal(trafficNav.length, 1);
  assert.equal(trafficNav[0].to, "/finops-reports");
  assert.equal(trafficNav[0].badge, "EE");

  const routes = registry.routesFor(["finops_reporting"]);
  assert.equal(routes.length, 1);
  assert.equal(routes[0].render(), "finops-page");

  const slots = registry.slotsFor("usage.header", ["finops_reporting"]);
  assert.equal(slots.length, 1);
  assert.equal(slots[0].render({ scope: "org" }), "export-banner:org");
});

test("ExtensionRegistry rejects duplicate extension ids", () => {
  const registry = new ExtensionRegistry([dummyFinOpsExtension]);
  assert.throws(
    () => registry.register({ id: "dummy-finops" }),
    /Duplicate UI extension id: dummy-finops/,
  );
});
