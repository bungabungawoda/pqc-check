import { describe, expect, it } from "vitest";
import { normalizeHost } from "./host";

describe("normalizeHost", () => {
  it.each([
    ["example.com", "example.com"],
    ["https://example.com/path?q=1", "example.com"],
    ["http://EXAMPLE.com.:443/", "example.com"],
    ["例子.测试", "xn--fsqu00a.xn--0zwm56d"],
  ])("accepts %s", (input, expected) => {
    expect(normalizeHost(input)).toBe(expected);
  });

  it.each([
    "",
    "localhost",
    "127.0.0.1",
    "[::1]",
    "foo.local",
    "https://example.com:8443",
    "bad host",
    "https://user:pass@example.com",
  ])("rejects %s", (input) => {
    expect(normalizeHost(input)).toBeNull();
  });
});
