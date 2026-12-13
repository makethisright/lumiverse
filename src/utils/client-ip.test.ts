import { describe, expect, test } from "bun:test";
import { Hono } from "hono";
import {
  getClientIp,
  ipMatchesRule,
  parseCidrRule,
  parseIp,
  selectForwardedClientIp,
} from "./client-ip";

describe("parseIp", () => {
  test("parses IPv4", () => {
    const parsed = parseIp("192.168.1.10");
    expect(parsed?.family).toBe(4);
    expect(parsed?.value).toBe((192n << 24n) | (168n << 16n) | (1n << 8n) | 10n);
  });

  test("rejects malformed IPv4", () => {
    expect(parseIp("1.2.3")).toBeNull();
    expect(parseIp("1.2.3.999")).toBeNull();
    expect(parseIp("not-an-ip")).toBeNull();
    expect(parseIp("")).toBeNull();
  });

  test("parses IPv6 with :: compression", () => {
    const parsed = parseIp("2001:db8::1");
    expect(parsed?.family).toBe(6);
    expect(parsed?.value).toBe((0x20010db8n << 96n) | 1n);
  });

  test("normalizes IPv4-mapped IPv6 to family 4", () => {
    const mapped = parseIp("::ffff:10.0.0.1");
    const plain = parseIp("10.0.0.1");
    expect(mapped?.family).toBe(4);
    expect(mapped?.value).toBe(plain?.value);
  });

  test("rejects malformed IPv6", () => {
    expect(parseIp(":::")).toBeNull();
    expect(parseIp("1::2::3")).toBeNull();
    expect(parseIp("12345::")).toBeNull();
    expect(parseIp("1:2:3:4:5:6:7")).toBeNull();
  });
});

describe("parseCidrRule / ipMatchesRule", () => {
  test("bare IP matches only itself", () => {
    const rule = parseCidrRule("203.0.113.7");
    expect(rule).not.toBeNull();
    expect(ipMatchesRule("203.0.113.7", rule!)).toBe(true);
    expect(ipMatchesRule("203.0.113.8", rule!)).toBe(false);
  });

  test("IPv4 CIDR matches inside the range only", () => {
    const rule = parseCidrRule("10.20.0.0/16");
    expect(ipMatchesRule("10.20.255.254", rule!)).toBe(true);
    expect(ipMatchesRule("10.21.0.1", rule!)).toBe(false);
    expect(ipMatchesRule("10.20.0.1", rule!)).toBe(true);
  });

  test("host bits in the rule network are normalized", () => {
    const loose = parseCidrRule("10.20.30.40/16");
    const strict = parseCidrRule("10.20.0.0/16");
    expect(loose?.network).toBe(strict?.network);
  });

  test("IPv6 CIDR matching", () => {
    const rule = parseCidrRule("fd12::/16");
    expect(ipMatchesRule("fd12:3456::abcd", rule!)).toBe(true);
    expect(ipMatchesRule("fd13::1", rule!)).toBe(false);
    // Families never cross-match.
    expect(ipMatchesRule("10.20.3.4", rule!)).toBe(false);
  });

  test("IPv4-mapped IPv6 peers match plain IPv4 rules", () => {
    const rule = parseCidrRule("172.18.0.0/16");
    expect(ipMatchesRule("::ffff:172.18.0.5", rule!)).toBe(true);
    expect(ipMatchesRule("172.18.0.5", rule!)).toBe(true);
    expect(ipMatchesRule("::ffff:172.19.0.5", rule!)).toBe(false);
  });

  test("rejects invalid entries", () => {
    expect(parseCidrRule("10.0.0.0/33")).toBeNull();
    expect(parseCidrRule("10.0.0.0/abc")).toBeNull();
    expect(parseCidrRule("banana")).toBeNull();
  });
});

describe("selectForwardedClientIp", () => {
  test("takes the rightmost entry when nothing in the chain is a known proxy", () => {
    // Single trusted peer appended the real client; the leftmost value was
    // pre-seeded by the client and must be ignored.
    const selected = selectForwardedClientIp(["1.2.3.4", "198.51.100.9"], () => false);
    expect(selected).toBe("198.51.100.9");
  });

  test("walks right-to-left past known proxies", () => {
    const proxies = new Set(["10.0.0.2", "10.0.0.3"]);
    const selected = selectForwardedClientIp(
      ["203.0.113.5", "10.0.0.3", "10.0.0.2"],
      (ip) => proxies.has(ip),
    );
    expect(selected).toBe("203.0.113.5");
  });

  test("spoofed trusted-proxy address on the left is not selected", () => {
    const proxies = new Set(["10.0.0.2"]);
    const selected = selectForwardedClientIp(
      ["10.0.0.2", "198.51.100.9", "10.0.0.2"],
      (ip) => proxies.has(ip),
    );
    expect(selected).toBe("198.51.100.9");
  });

  test("all-trusted chain falls back to the leftmost entry", () => {
    const selected = selectForwardedClientIp(["10.0.0.1", "10.0.0.2"], () => true);
    expect(selected).toBe("10.0.0.1");
  });

  test("empty chain yields null", () => {
    expect(selectForwardedClientIp([], () => false)).toBeNull();
  });
});

async function resolveClientIp(
  remoteIp: string,
  headers: Record<string, string> = {},
): Promise<string> {
  const app = new Hono();
  app.get("/ip", (c) => c.text(getClientIp(c)));
  const req = new Request("http://localhost/ip", { headers });
  const family = remoteIp.includes(":") ? "IPv6" : "IPv4";
  const res = await app.fetch(req, {
    requestIP: () => ({ address: remoteIp, family, port: 12345 }),
  });
  return res.text();
}

describe("getClientIp", () => {
  test("uses X-Forwarded-For when Forwarded header is absent", async () => {
    const ip = await resolveClientIp("127.0.0.1", {
      "x-forwarded-for": "198.51.100.25",
    });
    expect(ip).toBe("198.51.100.25");
  });

  test("takes the rightmost X-Forwarded-For entry behind a single private proxy", async () => {
    const ip = await resolveClientIp("10.0.0.2", {
      "x-forwarded-for": "1.2.3.4, 198.51.100.9",
    });
    expect(ip).toBe("198.51.100.9");
  });

  test("falls back to X-Forwarded-For when Forwarded has no valid for= entry", async () => {
    const withoutFor = await resolveClientIp("127.0.0.1", {
      forwarded: "proto=https;host=example.com",
      "x-forwarded-for": "198.51.100.42",
    });
    expect(withoutFor).toBe("198.51.100.42");

    const unknownFor = await resolveClientIp("127.0.0.1", {
      forwarded: "for=unknown",
      "x-forwarded-for": "2001:db8::9",
    });
    expect(unknownFor).toBe("2001:db8::9");
  });

  test("prefers Forwarded over X-Forwarded-For when Forwarded contains valid for= entries", async () => {
    const ip = await resolveClientIp("127.0.0.1", {
      forwarded: 'for="203.0.113.7:443"',
      "x-forwarded-for": "198.51.100.25",
    });
    expect(ip).toBe("203.0.113.7");
  });

  test("falls back to X-Real-IP when neither Forwarded nor X-Forwarded-For yields an IP", async () => {
    const ip = await resolveClientIp("127.0.0.1", {
      "x-real-ip": "198.51.100.77",
    });
    expect(ip).toBe("198.51.100.77");
  });

  test("falls back to remote IP when trusted proxy sends no forwarded headers", async () => {
    const ip = await resolveClientIp("127.0.0.1");
    expect(ip).toBe("127.0.0.1");
  });

  test("ignores X-Forwarded-For from untrusted public peers", async () => {
    const ip = await resolveClientIp("203.0.113.10", {
      "x-forwarded-for": "198.51.100.25",
    });
    expect(ip).toBe("203.0.113.10");
  });
});
