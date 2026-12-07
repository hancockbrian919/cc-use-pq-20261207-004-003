import test from 'node:test';
import assert from 'node:assert/strict';
import { digest } from '../src/protocol/canonical.js';
import {
  environment, addSite, addDevice, envelope, subscribe, lease,
  addGateway, manifest, aggregated, rules, NOW,
} from './support.js';

function promised(...envelopes) {
  return envelopes.map((value) => ({ device: value.body.device, sequence: value.body.sequence, envelope: value }));
}

function cluster(t, options = {}) {
  const context = environment(t);
  addSite(context.ledger, 'north', options.northRules ?? rules());
  addSite(context.ledger, 'south', rules());
  const n1 = addDevice(context.ledger, 'north', 'n1');
  const n2 = addDevice(context.ledger, 'north', 'n2');
  const s1 = addDevice(context.ledger, 'south', 's1');
  const gateway = addGateway(context.ledger, 'north', 'north-agg', ['n1', 'n2']);
  subscribe(context.ledger, 'forecast', options.sites ?? ['north', 'south']);
  subscribe(context.ledger, 'north-only', ['north']);
  return { ...context, n1, n2, s1, gateway };
}

test('synthetic run: interleaved arrival orders, restart, redelivery and a single confirmation', (t) => {
  const { ledger, reopen, advance, n1, n2, s1, gateway } = cluster(t);

  const n1a = envelope(n1, 1);
  const n2a = envelope(n2, 1);
  const n2b = envelope(n2, 2);
  const manifestA = manifest(gateway, promised(n1a, n2a));

  // Manifest arrives first; originals arrive in a different order than promised.
  assert.equal(ledger.ingestManifest(manifestA).status, 'incomplete');
  assert.equal(ledger.ingestAggregated(aggregated(n2a, gateway)).status, 'staged');
  // South data is independent and must still be deliverable.
  assert.equal(ledger.ingest(envelope(s1, 1)).status, 'released');
  const first = ledger.lease({ id: 'forecast', maximum: 100, ttlMs: 200 });
  assert.deepEqual(first.payload.map((item) => item.device), ['s1']);
  assert.equal(first.aggregation.length, 0);
  const firstReceipt = ledger.ack({ id: 'forecast', leaseId: first.id, manifest: first.manifest });
  assert.equal(firstReceipt.aggregations.length, 0);
  assert.equal(firstReceipt.cursor, first.through);

  // Simulate a lost delivery: let the next lease expire without confirmation.
  assert.equal(ledger.ingestAggregated(aggregated(n1a, gateway)).status, 'released');
  assert.equal(ledger.manifests().length, 1);
  assert.equal(ledger.manifests()[0].status, 'complete');

  const lost = ledger.lease({ id: 'forecast', maximum: 100, ttlMs: 30 });
  assert.equal(lost.payload.length, 2);
  assert.equal(lost.aggregation.length, 1);
  advance(30);
  assert.throws(() => ledger.ack({ id: 'forecast', leaseId: lost.id, manifest: lost.manifest }),
    { code: 'CONFLICT' });

  // Restart preserves the incomplete delivery for re-issuance at the same cursor.
  const restarted = reopen();
  const reissued = restarted.lease({ id: 'forecast', maximum: 100, ttlMs: 2000 });
  assert.notEqual(reissued.id, lost.id);
  assert.deepEqual(reissued.items.map((item) => item.device).sort(), ['n1', 'n2']);
  assert.equal(reissued.aggregation.length, 1);
  assert.deepEqual(reissued.aggregation[0].entries.map((entry) => entry.device).sort(), ['n1', 'n2']);
  const receipt = restarted.ack({ id: 'forecast', leaseId: reissued.id, manifest: reissued.manifest });
  assert.equal(receipt.aggregations.length, 1);
  assert.equal(receipt.aggregations[0].entries, 2);
  assert.deepEqual(restarted.ack({ id: 'forecast', leaseId: reissued.id, manifest: reissued.manifest }),
    receipt);

  // Replay the completed manifest and its originals in a different order.
  const replayManifest = restarted.ingestManifest(manifestA);
  assert.equal(replayManifest.outcome, 'duplicate');
  assert.equal(replayManifest.status, 'complete');
  const replayN2 = restarted.ingestAggregated(aggregated(n2a, gateway));
  assert.equal(replayN2.outcome, 'duplicate');
  const replayN1 = restarted.ingestAggregated(aggregated(n1a, gateway));
  assert.equal(replayN1.outcome, 'duplicate');

  // A second manifest for later sequences completes independently.
  const manifestB = manifest(gateway, promised(n2b));
  assert.equal(restarted.ingestManifest(manifestB).status, 'incomplete');
  assert.equal(restarted.ingestAggregated(aggregated(n2b, gateway)).status, 'released');
  assert.equal(restarted.manifest(digest(manifestB.body)).status, 'complete');

  // n1 sequence 2 arrives directly as ordinary data and needs no manifest.
  assert.equal(restarted.ingest(envelope(n1, 2)).status, 'released');

  const tail = restarted.lease({ id: 'forecast', maximum: 100, ttlMs: 2000 });
  assert.deepEqual(tail.items.map((item) => item.device), ['n2', 'n1']);
  assert.equal(tail.aggregation.length, 1);
  assert.equal(restarted.ack({ id: 'forecast', leaseId: tail.id, manifest: tail.manifest }).aggregations.length, 1);
  assert.equal(restarted.backlog('forecast').total, 0);
  assert.equal(restarted.status().receiving.aggregations.complete, 2);
});

test('synthetic run: a manifest that could never complete is never published', (t) => {
  const { ledger, advance, n1, n2, gateway } = cluster(t);
  const n1a = envelope(n1, 1);
  const promisedManifest = manifest(gateway, promised(n1a, envelope(n2, 1)));
  ledger.ingestManifest(promisedManifest);
  assert.equal(ledger.ingestAggregated(aggregated(n1a, gateway)).status, 'staged');
  assert.equal(ledger.manifests()[0].counts.verified, 1);
  assert.equal(ledger.manifests()[0].counts.waiting, 1);
  advance(5000);
  // Even after enough time for retries, the incomplete aggregation is not a lease item.
  const delivery = ledger.lease({ id: 'forecast', maximum: 100, ttlMs: 2000 });
  assert.equal(delivery.status, 'empty');
  assert.equal(ledger.status().receiving.aggregations.complete, 0);
  assert.equal(ledger.record('n1', 1).status, 'staged');
});

test('synthetic run: site isolation and scope narrowing never leak a manifest outside the subscription', (t) => {
  const { ledger, n1, n2, gateway } = cluster(t);
  const n1a = envelope(n1, 1);
  const n2a = envelope(n2, 1);
  const signer = manifest(gateway, promised(n1a, n2a));
  ledger.ingestManifest(signer);
  ledger.ingestAggregated(aggregated(n1a, gateway));
  ledger.ingestAggregated(aggregated(n2a, gateway));

  const northOnly = lease(ledger, 'north-only');
  assert.equal(northOnly.aggregation.length, 1);
  assert.equal(ledger.ack({ id: 'north-only', leaseId: northOnly.id, manifest: northOnly.manifest })
    .aggregations[0].entries, 2);

  const both = lease(ledger, 'forecast');
  const narrowed = ledger.changeScope({ id: 'forecast', expectedRevision: 1, sites: ['north'] });
  assert.equal(narrowed.revision, 2);
  assert.throws(() => ledger.ack({ id: 'forecast', leaseId: both.id, manifest: both.manifest }),
    { code: 'CONFLICT' });
  const after = lease(ledger, 'forecast');
  // Originals of the north manifest were previously visible; after narrowing
  // the same-site originals remain deliverable but the receipt no longer leaks south.
  assert.equal(after.items.every((item) => item.site === 'north'), true);
  assert.equal(after.aggregation.length, 1);
  assert.deepEqual(after.aggregation[0].entries.map((entry) => entry.device).sort(), ['n1', 'n2']);
});

test('synthetic run: a manifest with a device outside the gateway scope is rejected without partial trust', (t) => {
  const { ledger, n1, s1, gateway } = cluster(t);
  const north = envelope(n1, 1);
  const south = envelope(s1, 1);
  const overreach = manifest(gateway, [...promised(north), { device: 's1', sequence: 1, envelope: south }],
    { devices: ['n1', 'n2', 's1'] });
  assert.equal(ledger.ingestManifest(overreach).reason, 'DEVICE_OUTSIDE_SCOPE');
  assert.deepEqual(ledger.manifests(), []);
  assert.equal(ledger.status().receiving.aggregations.total, 0);
  // The valid north original still arrives directly as an ordinary record.
  assert.equal(ledger.ingest(north).status, 'released');

  // An original attributed to a gateway that was never registered is refused.
  assert.equal(ledger.ingestAggregated(aggregated(envelope(n1, 2), { id: 'ghost' })).reason,
    'UNKNOWN_GATEWAY');
});
