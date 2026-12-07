import test from 'node:test';
import assert from 'node:assert/strict';
import { digest } from '../src/protocol/canonical.js';
import {
  environment, addSite, addDevice, envelope, subscribe, lease,
  addGateway, manifest, aggregated, rules, NOW,
} from './support.js';

function setup(t, options = {}) {
  const context = environment(t);
  addSite(context.ledger, 'east', options.rules ?? rules());
  addSite(context.ledger, 'west', options.westRules ?? rules());
  const a = addDevice(context.ledger, 'east', 'a');
  const b = addDevice(context.ledger, 'east', 'b');
  const w = addDevice(context.ledger, 'west', 'w');
  const gateway = addGateway(context.ledger, 'east', 'agg-east', ['a', 'b']);
  subscribe(context.ledger, 'forecast', options.sites ?? ['east']);
  return { ...context, a, b, w, gateway };
}

function promised(...envelopes) {
  return envelopes.map((value) => ({ device: value.body.device, sequence: value.body.sequence, envelope: value }));
}

test('a manifest is complete only after every promised device original is trusted', (t) => {
  const { ledger, a, b, gateway } = setup(t);
  const first = envelope(a, 1);
  const second = envelope(b, 1);
  const signer = manifest(gateway, promised(first, second));
  const accepted = ledger.ingestManifest(signer);
  assert.equal(accepted.outcome, 'accepted');
  assert.equal(accepted.status, 'incomplete');
  assert.deepEqual(accepted.counts, { verified: 0, waiting: 2, conflicted: 0 });

  const staged = ledger.ingestAggregated(aggregated(first, gateway));
  assert.equal(staged.outcome, 'accepted');
  assert.equal(staged.status, 'staged');
  // One original is insufficient; the manifest cannot be published as a whole.
  assert.equal(ledger.manifests()[0].status, 'incomplete');
  assert.equal(ledger.lease({ id: 'forecast', maximum: 10, ttlMs: 1000 }).status, 'empty');
  assert.equal(ledger.record('a', 1).status, 'staged');
  assert.equal(ledger.progress('a').through, 0);

  const rest = ledger.ingestAggregated(aggregated(second, gateway));
  assert.equal(rest.status, 'released');
  assert.deepEqual(rest.published.map((entry) => entry.manifestId), [digest(signer.body)]);
  assert.equal(ledger.manifests()[0].status, 'complete');
  assert.deepEqual(ledger.manifests()[0].counts, { verified: 2, waiting: 0, conflicted: 0 });
  assert.equal(ledger.progress('a').through, 1);
  assert.equal(ledger.progress('b').through, 1);
  assert.equal(ledger.record('a', 1).manifestIds.length, 1);
});

test('originals may arrive before or after their manifest and survive restart', (t) => {
  const { ledger, reopen, a, b, gateway } = setup(t);
  const first = envelope(a, 1);
  const second = envelope(b, 1);
  // An original without a signed promise is not stageable.
  assert.equal(ledger.ingestAggregated(aggregated(first, gateway)).reason, 'NO_MATCHING_MANIFEST');
  const signer = manifest(gateway, promised(first, second));
  ledger.ingestManifest(signer);
  assert.equal(ledger.ingestAggregated(aggregated(first, gateway)).status, 'staged');
  const restarted = reopen();
  assert.equal(restarted.ingestAggregated(aggregated(second, gateway)).status, 'released');
  assert.equal(restarted.manifests()[0].status, 'complete');
  const delivery = restarted.lease({ id: 'forecast', maximum: 10, ttlMs: 1000 });
  assert.equal(delivery.aggregation.length, 1);
  assert.deepEqual(delivery.aggregation[0].entries.map((entry) => entry.device), ['a', 'b']);
  assert.equal(restarted.ack({ id: 'forecast', leaseId: delivery.id, manifest: delivery.manifest }).cursor,
    delivery.through);
});

test('a manifest arriving after its originals were delivered directly still completes', (t) => {
  const { ledger, a, b, gateway } = setup(t);
  const first = envelope(a, 1);
  const second = envelope(b, 1);
  assert.equal(ledger.ingest(first).status, 'released');
  assert.equal(ledger.ingest(second).status, 'released');
  const signer = manifest(gateway, promised(first, second));
  const result = ledger.ingestManifest(signer);
  assert.equal(result.status, 'complete');
  assert.deepEqual(result.counts, { verified: 2, waiting: 0, conflicted: 0 });
  assert.deepEqual(result.published.map((entry) => entry.manifestId), [digest(signer.body)]);
  const delivery = lease(ledger, 'forecast');
  assert.deepEqual(delivery.items.map((item) => item.device), ['a', 'b']);
  assert.equal(delivery.aggregation.length, 1);
});

test('a gateway may only declare completeness for its approved site and device scope', (t) => {
  const { ledger, a, w, gateway } = setup(t);
  const first = envelope(a, 1);
  const west = envelope(w, 1);

  const outOfScope = manifest(gateway, [...promised(first), { device: 'w', sequence: 1, envelope: west }],
    { devices: ['a', 'b', 'w'] });
  assert.equal(ledger.ingestManifest(outOfScope).reason, 'DEVICE_OUTSIDE_SCOPE');
  assert.equal(ledger.manifests().length, 0);

  const forgedSignature = { body: manifest(gateway, promised(first)).body, signature: 'x'.repeat(88) };
  assert.throws(() => ledger.ingestManifest(forgedSignature), { code: 'INVALID_INPUT' });

  const tampered = manifest(gateway, promised(first));
  tampered.signature = manifest(gateway, promised(first)).signature.split('').reverse().join('');
  assert.throws(() => ledger.ingestManifest(tampered), { code: 'INVALID_INPUT' });

  const unknown = manifest({ ...gateway, id: 'ghost' }, promised(first));
  assert.equal(ledger.ingestManifest(unknown).reason, 'UNKNOWN_GATEWAY');

  const mismatchedSite = manifest({ ...gateway, site: 'west' }, promised(west));
  assert.equal(ledger.ingestManifest(mismatchedSite).reason, 'GATEWAY_IDENTITY_MISMATCH');
});

test('a repeated manifest continues the same aggregation without a second completion', (t) => {
  const { ledger, a, b, gateway } = setup(t);
  const first = envelope(a, 1);
  const second = envelope(b, 1);
  const signer = manifest(gateway, promised(first, second));
  const original = ledger.ingestManifest(signer);
  const duplicate = ledger.ingestManifest(signer);
  assert.equal(duplicate.outcome, 'duplicate');
  assert.equal(duplicate.manifestId, original.manifestId);
  assert.equal(duplicate.status, 'incomplete');
  assert.equal(ledger.manifests().length, 1);

  assert.equal(ledger.ingestAggregated(aggregated(first, gateway)).status, 'staged');
  assert.equal(ledger.ingestAggregated(aggregated(first, gateway)).outcome, 'duplicate');
  assert.equal(ledger.manifests().length, 1);
  ledger.ingestAggregated(aggregated(second, gateway));
  const repeat = ledger.ingestManifest(signer);
  assert.equal(repeat.outcome, 'duplicate');
  assert.equal(repeat.status, 'complete');
  assert.equal(ledger.manifests().length, 1);
  const deliveries = ledger.lease({ id: 'forecast', maximum: 100, ttlMs: 1000 });
  assert.deepEqual(deliveries.aggregation.map((entry) => entry.manifestId), [original.manifestId]);
});

test('a different original at a promised sequence cannot enter the trusted stream', (t) => {
  const { ledger, a, b, gateway } = setup(t);
  const first = envelope(a, 1);
  const second = envelope(b, 1);
  const signer = manifest(gateway, promised(first, second));
  ledger.ingestManifest(signer);
  assert.equal(ledger.ingestAggregated(aggregated(first, gateway)).status, 'staged');

  // A direct original for the staged device sequence but distinct content is a conflict.
  const directConflict = envelope(a, 1, {
    capturedAt: NOW + 80,
    readings: [{ time: NOW - 500, metric: 'pressure', unit: 'kpa', value: 90 }],
  });
  const rejected = ledger.ingest(directConflict);
  assert.equal(rejected.reason, 'SEQUENCE_CONFLICT');
  assert.equal(ledger.record('a', 1).digest, digest(first));

  // Nor may a gateway deliver that distinct original as if it were promised.
  const viaGateway = ledger.ingestAggregated(aggregated(directConflict, gateway));
  // The forged digest does not match any promise, so it is refused outright.
  assert.equal(viaGateway.reason, 'MANIFEST_DIGEST_MISMATCH');

  ledger.ingestAggregated(aggregated(second, gateway));
  assert.equal(ledger.manifests()[0].status, 'complete');
  assert.equal(ledger.record('a', 1).digest, digest(first));
});

test('an unverified manifest original is never trusted and never merged', (t) => {
  const { ledger, a, b, gateway } = setup(t);
  const first = envelope(a, 1);
  const second = envelope(b, 1);
  const signer = manifest(gateway, promised(first, second));
  const originalManifest = ledger.ingestManifest(signer);
  const originalManifestId = originalManifest.manifestId;
  assert.equal(ledger.ingestAggregated(aggregated(first, gateway)).status, 'staged');

  // A gateway-relayed original whose digest was promised by the manifest but
  // whose device signature would be broken cannot match the promise, so it is
  // refused and the entry stays waiting.
  const broken = envelope(a, 1);
  broken.body.readings[0].value = 51;
  const result = ledger.ingestAggregated(aggregated(broken, gateway));
  assert.equal(result.reason, 'MANIFEST_DIGEST_MISMATCH');
  assert.equal(ledger.record('a', 1).status, 'staged');
  assert.equal(ledger.manifests()[0].counts.verified, 1);
  assert.equal(ledger.manifests()[0].counts.waiting, 1);

  // A manifest that falsely promises that digest still cannot make the device
  // original trusted: device signature verification is independent.
  const forgedPromise = manifest(gateway, promised(broken));
  const forged = ledger.ingestManifest(forgedPromise);
  assert.equal(ledger.ingestAggregated(aggregated(broken, gateway)).reason, 'SIGNATURE_INVALID');
  const forgedState = ledger.manifest(forged.manifestId);
  assert.equal(forgedState.status, 'incomplete');
  // The promised digest conflicts with the already-trusted original at a#1.
  assert.equal(forgedState.entries[0].status, 'conflicted');
  assert.equal(ledger.manifest(originalManifestId).status, 'incomplete');
});

test('delivery interleaves ordinary records while the manifest is still missing pieces', (t) => {
  const { ledger, a, w, gateway } = setup(t, { sites: ['east', 'west'] });
  const eastFirst = envelope(a, 1);
  const eastSecond = envelope(a, 2);
  const signer = manifest(gateway, promised(eastFirst, eastSecond));
  ledger.ingestManifest(signer);
  assert.equal(ledger.ingestAggregated(aggregated(eastFirst, gateway)).status, 'staged');
  assert.equal(ledger.manifests()[0].status, 'incomplete');
  // Unrelated west data is not continuity-dependent on the east manifest.
  assert.equal(ledger.ingest(envelope(w, 1)).status, 'released');
  const ordinary = ledger.lease({ id: 'forecast', maximum: 10, ttlMs: 1000 });
  assert.deepEqual(ordinary.payload.map((item) => item.device), ['w']);
  assert.equal(ordinary.aggregation.length, 0);
  assert.equal(ordinary.items.length, 1);
  const receipt = ledger.ack({ id: 'forecast', leaseId: ordinary.id, manifest: ordinary.manifest });
  assert.equal(receipt.cursor, ordinary.through);

  // The second promised east batch is still missing; nothing east is deliverable.
  assert.equal(ledger.manifests()[0].status, 'incomplete');
  assert.equal(ledger.manifests()[0].counts.verified, 1);
  assert.equal(ledger.progress('a').through, 0);
  const blocked = ledger.lease({ id: 'forecast', maximum: 10, ttlMs: 1000 });
  assert.equal(blocked.status, 'empty');

  // The missing promised batch arrives through the gateway and completes it.
  const repaired = ledger.ingestAggregated(aggregated(eastSecond, gateway));
  assert.deepEqual(repaired.released.map((entry) => entry.sequence), [1, 2]);
  assert.equal(ledger.manifests()[0].status, 'complete');
  const finished = ledger.lease({ id: 'forecast', maximum: 10, ttlMs: 1000 });
  assert.deepEqual(finished.payload.map((item) => item.sequence), [1, 2]);
  assert.equal(finished.aggregation.length, 1);
  assert.deepEqual(finished.aggregation[0].entries.map((entry) => entry.sequence), [1, 2]);
});

test('acknowledgement is idempotent across retries, restarts and lease expiry', (t) => {
  const { ledger, reopen, advance, a, b, gateway } = setup(t);
  const first = envelope(a, 1);
  const second = envelope(b, 1);
  const signer = manifest(gateway, promised(first, second));
  ledger.ingestManifest(signer);
  ledger.ingestAggregated(aggregated(first, gateway));
  ledger.ingestAggregated(aggregated(second, gateway));

  const delivery = ledger.lease({ id: 'forecast', maximum: 10, ttlMs: 50 });
  const receipt = ledger.ack({ id: 'forecast', leaseId: delivery.id, manifest: delivery.manifest });
  assert.equal(receipt.received, 2);
  assert.equal(receipt.aggregations.length, 1);
  assert.equal(receipt.aggregations[0].manifestId, signer.body ? digest(signer.body) : null);
  assert.equal(receipt.aggregations[0].entries, 2);

  advance(1000);
  assert.deepEqual(ledger.ack({ id: 'forecast', leaseId: delivery.id, manifest: delivery.manifest }),
    receipt);
  assert.deepEqual(reopen().ack({ id: 'forecast', leaseId: delivery.id, manifest: delivery.manifest }),
    receipt);
  assert.equal(ledger.subscription('forecast').receipts.length, 1);

  // A later lease never re-delivers or re-confirms the completed aggregation.
  const next = ledger.lease({ id: 'forecast', maximum: 10, ttlMs: 1000 });
  assert.equal(next.status, 'empty');
});

test('gateway registration enforces a single-site device scope and key windows', (t) => {
  const { ledger, advance, a, w } = setup(t);
  // A gateway cannot be approved over devices from two sites.
  assert.throws(() => addGateway(ledger, 'east', 'multi', ['a', 'w']), { code: 'CONFLICT' });

  const gateway = addGateway(ledger, 'east', 'windowed', ['a'], {
    validFrom: NOW,
    validUntil: NOW + 1000,
  });
  const first = envelope(a, 1);
  const signer = manifest(gateway, promised(first));
  advance(1000);
  // The gateway key is outside its validity interval; no completeness claim is trusted.
  assert.equal(ledger.ingestManifest(signer).reason, 'GATEWAY_KEY_OUT_OF_PERIOD');
  assert.equal(ledger.manifests().length, 0);

  // Registered gateway listings expose the scope but never the signing material.
  const listed = ledger.gateway('windowed');
  assert.equal(listed.publicKey, undefined);
  assert.equal(listed.keyFingerprint.length, 64);
  assert.deepEqual(listed.devices, ['a']);
  void w;
});

test('a disabled site stops accepting manifests and aggregated originals', (t) => {
  const { ledger, a, gateway } = setup(t);
  const first = envelope(a, 1);
  const signer = manifest(gateway, promised(first));
  ledger.ingestManifest(signer);
  ledger.ingestAggregated(aggregated(first, gateway));
  assert.equal(ledger.manifests()[0].status, 'complete');

  const disabled = ledger.disableSite({ id: 'east', reason: 'Isolate east', expectedRevision: 1 });
  assert.equal(disabled.site.active, false);
  const later = envelope(a, 2);
  const laterManifest = manifest(gateway, promised(later));
  assert.equal(ledger.ingestManifest(laterManifest).reason, 'SITE_DISABLED');
  assert.equal(ledger.ingestAggregated(aggregated(later, gateway)).reason, 'NO_MATCHING_MANIFEST');
  // Previously completed aggregation evidence is retained.
  assert.equal(ledger.manifests().length, 1);
});

test('a complete manifest is not published until its originals are released in contiguous streams', (t) => {
  const { ledger, a, b, gateway } = setup(t);
  // Sequence 2 of device a and 3 of device b arrive directly but stay pending
  // because earlier sequences are missing.
  const a2 = envelope(a, 2);
  const b3 = envelope(b, 3);
  assert.equal(ledger.ingest(a2).status, 'pending');
  assert.equal(ledger.ingest(b3).status, 'pending');
  const signer = manifest(gateway, promised(a2, b3));
  // Every promised digest is already accepted, so the manifest is complete...
  assert.equal(ledger.ingestManifest(signer).status, 'complete');
  // ...but publication waits for the originals themselves to be released.
  assert.equal(ledger.manifests()[0].publishedAt, null);
  assert.equal(ledger.manifests()[0].releaseIndex, null);
  assert.equal(ledger.lease({ id: 'forecast', maximum: 10, ttlMs: 1000 }).status, 'empty');

  // Filling the gaps privately releases the originals, and only then publishes
  // the complete aggregation as one unit.
  assert.equal(ledger.ingest(envelope(a, 1)).status, 'released');
  assert.equal(ledger.ingest(envelope(b, 1)).status, 'released');
  assert.equal(ledger.ingest(envelope(b, 2)).status, 'released');
  const complete = ledger.manifests()[0];
  assert.equal(complete.status, 'complete');
  assert.notEqual(complete.publishedAt, null);
  const delivery = ledger.lease({ id: 'forecast', maximum: 100, ttlMs: 1000 });
  assert.deepEqual(delivery.payload.map((item) => item.sequence), [1, 2, 1, 2, 3]);
  assert.equal(delivery.aggregation.length, 1);
  assert.equal(ledger.ack({ id: 'forecast', leaseId: delivery.id, manifest: delivery.manifest })
    .aggregations[0].entries, 2);
});

test('a subscription only receives aggregations wholly inside its authorized sites', (t) => {
  const { ledger, a, w, gateway } = setup(t, { sites: ['east'] });
  // An unscoped west subscriber exists but the east gateway knows nothing of west.
  subscribe(ledger, 'west-client', ['west']);
  const eastFirst = envelope(a, 1);
  const westFirst = envelope(w, 1);
  // The manifest declares a device outside the gateway scope; it is refused.
  const bad = manifest(gateway, [...promised(eastFirst), { device: 'w', sequence: 1, envelope: westFirst }],
    { devices: ['a', 'b', 'w'] });
  assert.equal(ledger.ingestManifest(bad).reason, 'DEVICE_OUTSIDE_SCOPE');
  assert.deepEqual(ledger.manifests(), []);

  const good = manifest(gateway, promised(eastFirst));
  ledger.ingestManifest(good);
  ledger.ingestAggregated(aggregated(eastFirst, gateway));
  const east = ledger.lease({ id: 'forecast', maximum: 10, ttlMs: 1000 });
  assert.equal(east.aggregation.length, 1);
  assert.deepEqual(east.aggregation[0].entries.map((entry) => entry.site), ['east']);
});

