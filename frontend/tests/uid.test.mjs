import { test } from "node:test";
import assert from "node:assert/strict";
import { randomId } from "../src/lib/uid.ts";

const V4 = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

function withCrypto(value, run) {
  const original = Object.getOwnPropertyDescriptor(globalThis, "crypto");
  Object.defineProperty(globalThis, "crypto", { value, configurable: true });
  try {
    return run();
  } finally {
    if (original) Object.defineProperty(globalThis, "crypto", original);
    else delete globalThis.crypto;
  }
}

test("uses crypto.randomUUID when the context exposes it", () => {
  withCrypto({ randomUUID: () => "11111111-1111-4111-8111-111111111111" }, () => {
    assert.equal(randomId(), "11111111-1111-4111-8111-111111111111");
  });
});

test("falls back to getRandomValues when randomUUID is absent (insecure context)", () => {
  const crypto = {
    getRandomValues: (bytes) => {
      for (let i = 0; i < bytes.length; i++) bytes[i] = i;
      return bytes;
    },
  };
  withCrypto(crypto, () => {
    const id = randomId();
    assert.match(id, V4);
    assert.equal(id, "00010203-0405-4607-8809-0a0b0c0d0e0f");
  });
});

test("falls back to Math.random when no Web Crypto is available", () => {
  withCrypto(undefined, () => {
    assert.match(randomId(), V4);
    assert.notEqual(randomId(), randomId());
  });
});
