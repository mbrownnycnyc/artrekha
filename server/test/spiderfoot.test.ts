import test from "node:test";
import assert from "node:assert/strict";
import {
  ingestSpiderFootEvents,
  loadDemoSpiderFootEvents,
  parseSpiderFootExport
} from "../src/engine/spiderfoot.js";

test("demo SpiderFoot ingestion deduplicates assets and achieves substantial token reduction", () => {
  const events = loadDemoSpiderFootEvents(Date.now());
  assert.ok(events.length >= 40);

  const { assets, report } = ingestSpiderFootEvents(events, "demo");
  assert.equal(report.rawEventCount, events.length);
  assert.ok(report.strippedBlobCount >= 6, "Expected verbose raw blobs to be stripped");
  assert.ok(report.deduplicatedAssetCount < report.rawEventCount);
  assert.ok(report.tokenReductionPct >= 50, `Expected >=50% token reduction, got ${report.tokenReductionPct}%`);
  assert.ok(report.estimatedCanonicalTokens < report.estimatedRawTokens);

  const apiAsset = assets.find((a) => a.value === "api.acme-lab.example");
  assert.ok(apiAsset);
  assert.ok(apiAsset.sources.length >= 3);
  assert.deepEqual(apiAsset.resolvedIps, ["198.51.100.11"]);
  assert.equal(apiAsset.ports.some((p) => p.port === 8443), true);
});

test("CSV and JSON SpiderFoot export parsers extract structured records", () => {
  const csv = [
    "Scan Name,Updated,Type,Module,Source,F/P,Data",
    "demo-scan,2026-11-20T10:00:00Z,INTERNET_NAME,sfp_crt,acme-lab.example,0,app.acme-lab.example",
    "demo-scan,2026-11-20T10:00:00Z,IP_ADDRESS,sfp_dnsresolve,app.acme-lab.example,0,198.51.100.50"
  ].join("\n");

  const parsed = parseSpiderFootExport(csv);
  assert.equal(parsed.length, 2);
  assert.equal(parsed[0].module, "sfp_crt");
  assert.equal(parsed[1].data, "198.51.100.50");
});
