import assert from "node:assert/strict";
import { test } from "node:test";
import { releaseVersion } from "./prepare-release.mjs";

test("fork versions preserve the upstream version and reject unsafe metadata", () => {
  assert.equal(releaseVersion({ upstream: "v0.12.4", revision: 1 }), "0.12.4-custom.1");
  for (const metadata of [
    { upstream: "main", revision: 1 },
    { upstream: "v0.12.4;echo bad", revision: 1 },
    { upstream: "v0.12.4", revision: 0 },
    { upstream: "v0.12.4", revision: "1" },
  ])
    assert.throws(() => releaseVersion(metadata));
});
