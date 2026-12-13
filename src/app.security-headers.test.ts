import { afterAll, describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const dataDir = mkdtempSync(join(tmpdir(), "lumiverse-security-headers-"));
process.env.DATA_DIR = dataDir;
process.env.FRONTEND_DIR = "";
process.env.TRUSTED_ORIGINS = [
  "https://app.example.test",
  "http://localhost",
  "http://localhost:7860",
  "http://127.0.0.1",
  "http://127.0.0.1:7860",
].join(",");
delete process.env.AUTH_BASE_URL;

const { initIdentity } = await import("./crypto/init");
const { initDatabase, closeDatabase } = await import("./db/connection");
const { runMigrations } = await import("./db/migrate");
await initIdentity();
const db = initDatabase(":memory:");
await runMigrations(db);
const { auth } = await import("./auth");
await auth.$context;
const { default: app } = await import("./app");
const { userMediaServingHeaders } = await import("./utils/user-media-headers");

const IMAGE_ID = "image-gen-csp-test";
const IMAGE_FILENAME = "image-gen-csp-test.svg";
mkdirSync(join(dataDir, "images"), { recursive: true });
writeFileSync(
  join(dataDir, "images", IMAGE_FILENAME),
  '<svg xmlns="http://www.w3.org/2000/svg"></svg>',
);
db.query(
  "INSERT INTO images (id, filename, original_filename, mime_type) VALUES (?, ?, ?, ?)",
).run(IMAGE_ID, IMAGE_FILENAME, IMAGE_FILENAME, "image/svg+xml");

afterAll(() => {
  closeDatabase();
  rmSync(dataDir, { recursive: true, force: true });
});

describe("global security-header middleware", () => {
  test("sets X-Frame-Options and default CSP on non-localhost routes without a route-level CSP", async () => {
    const response = await app.request(
      "https://app.example.test/api/v1/openrouter/oauth-landing",
      { headers: { host: "app.example.test" } },
    );

    expect(response.status).toBe(200);
    expect(response.headers.get("X-Frame-Options")).toBe("DENY");
    expect(response.headers.get("Content-Security-Policy")).toBe(
      "frame-ancestors 'none';",
    );
  });

  test("preserves route-level CSP while still setting X-Frame-Options on non-localhost routes", async () => {
    const response = await app.request(
      `https://app.example.test/api/v1/image-gen/results/${IMAGE_ID}`,
      { headers: { host: "app.example.test" } },
    );

    expect(response.status).toBe(200);
    expect(response.headers.get("X-Frame-Options")).toBe("DENY");
    expect(response.headers.get("Content-Security-Policy")).toBe(
      userMediaServingHeaders("image/svg+xml")["Content-Security-Policy"],
    );
    expect(response.headers.get("Content-Security-Policy")).toContain("sandbox");
  });

  test.each([
    "localhost",
    "localhost:7860",
    "127.0.0.1",
    "127.0.0.1:7860",
  ])("exempts %s from middleware X-Frame-Options and default CSP", async (host) => {
    const response = await app.request(
      `http://${host}/api/v1/openrouter/oauth-landing`,
      { headers: { host } },
    );

    expect(response.status).toBe(200);
    expect(response.headers.get("X-Frame-Options")).toBeNull();
    expect(response.headers.get("Content-Security-Policy")).toBeNull();
  });
});
