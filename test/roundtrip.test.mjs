import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import app from "../app.js";

const root = fileURLToPath(new URL("..", import.meta.url));
const work = join(root, "test", "tmp", "roundtrip");

function buildFixture() {
  rmSync(work, { recursive: true, force: true });
  mkdirSync(join(root, "test", "tmp"), { recursive: true });
  execFileSync("python3", ["test/fixtures.py", work], { cwd: root });
  execFileSync("python3", ["build.py", "--roster", join(work, "roster.xlsx"), "--certs", join(work, "certs"), "--out", join(work, "site"), "--decoys", "2"], { cwd: root });
  return JSON.parse(readFileSync(join(work, "site", "config.json"), "utf8"));
}

const config = buildFixture();
test.after(() => rmSync(work, { recursive: true, force: true }));

test("correct messy number decrypts exact synthetic PDF bytes", async () => {
  const material = await app.deriveMaterial("+65 0000 0001", config);
  const decrypted = await app.decryptBlob(readFileSync(join(work, "site", "blobs", `${material.blobId}.bin`)), material.aesKey);
  assert.deepEqual(Buffer.from(decrypted), Buffer.from("%PDF-1.4\n% synthetic fixture A\n%%EOF\n"));
});

test("one fixture phone cannot locate or decrypt another fixture blob", async () => {
  const first = await app.deriveMaterial("00000001", config);
  const second = await app.deriveMaterial("00000002", config);
  assert.notEqual(first.blobId, second.blobId);
  const other = readFileSync(join(work, "site", "blobs", `${second.blobId}.bin`));
  await assert.rejects(app.decryptBlob(other, first.aesKey));
});

test("unregistered number maps to no blob file", async () => {
  const material = await app.deriveMaterial("00000009", config);
  assert.equal(existsSync(join(work, "site", "blobs", `${material.blobId}.bin`)), false);
});
