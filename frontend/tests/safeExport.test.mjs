import { test } from "node:test";
import assert from "node:assert/strict";
import { shellQuote, csvCell } from "../src/lib/safeExport.ts";

test("shellQuote escapes single quotes safely for POSIX shells", () => {
  assert.equal(shellQuote("plain"), "'plain'");
  assert.equal(
    shellQuote(`{"msg":"don't $(whoami)"}`),
    `'{"msg":"don'\\''t $(whoami)"}'`,
  );
  assert.equal(shellQuote("a'b'c"), "'a'\\''b'\\''c'");
});

test("csvCell neutralizes formula-injection prefixes and quotes RFC 4180 delimiters", () => {
  assert.equal(csvCell("plain"), "plain");
  assert.equal(csvCell("123.45"), "123.45");
  assert.equal(csvCell("=CMD|' /C calc'!A0"), "'=CMD|' /C calc'!A0");
  assert.equal(csvCell("+1+1"), "'+1+1");
  assert.equal(csvCell("-2+3"), "'-2+3");
  assert.equal(csvCell("@SUM(A1:A2)"), "'@SUM(A1:A2)");
  assert.equal(csvCell("\t=1+1"), "'\t=1+1");
  assert.equal(csvCell("\r=1+1"), `"'` + `\r=1+1"`);
  assert.equal(csvCell("  =HYPERLINK(\"http://evil\")"), `"'  =HYPERLINK(""http://evil"")"`);
  assert.equal(csvCell("a,b"), '"a,b"');
  assert.equal(csvCell('a"b'), '"a""b"');
  assert.equal(csvCell("a\nb"), '"a\nb"');
});
