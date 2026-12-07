import { digest } from '../protocol/canonical.js';
import { requireCondition } from '../protocol/validation.js';

export function initialState() {
  return {
    version: 1,
    sites: {},
    devices: {},
    gateways: {},
    streams: {},
    released: [],
    attempts: [],
    quarantine: {},
    manifests: {},
    subscriptions: {},
    leases: {},
    nextAttempt: 1,
    nextRecord: 1,
    nextRelease: 1,
    audit: [],
  };
}

function integrity(condition, message) {
  requireCondition(condition, 'INTEGRITY_FAILURE', message);
}

export function auditEvent(state, { action, input, result, now }) {
  const previous = state.audit.at(-1);
  integrity(!previous || now >= previous.time, 'transaction time precedes previous transaction');
  const event = {
    sequence: state.audit.length + 1,
    time: now,
    action,
    requestDigest: digest(input),
    resultDigest: digest(result),
    previous: previous?.hash ?? null,
  };
  event.hash = digest(event);
  state.audit.push(event);
  return event;
}

function verifyAudit(state) {
  let previous = null;
  let time = 0;
  for (const [index, entry] of state.audit.entries()) {
    const { hash, ...body } = entry;
    integrity(entry.sequence === index + 1, 'audit sequence mismatch');
    integrity(entry.previous === previous && digest(body) === hash, 'audit chain mismatch');
    integrity(entry.time >= time, 'audit time is not monotonic');
    previous = hash;
    time = entry.time;
  }
}

function verifyTrust(state) {
  for (const [id, site] of Object.entries(state.sites)) {
    integrity(site.id === id && Number.isSafeInteger(site.revision), 'site identity mismatch');
  }
  for (const [id, device] of Object.entries(state.devices)) {
    integrity(device.id === id && Object.hasOwn(state.sites, device.site), 'device identity mismatch');
    integrity(device.keyFingerprint === digest(device.publicKey), 'device key fingerprint mismatch');
  }
  for (const [id, gateway] of Object.entries(state.gateways)) {
    integrity(gateway.id === id && Object.hasOwn(state.sites, gateway.site), 'gateway identity mismatch');
    integrity(gateway.keyFingerprint === digest(gateway.publicKey), 'gateway key fingerprint mismatch');
    integrity(Array.isArray(gateway.devices) && gateway.devices.length > 0, 'gateway scope is empty');
    for (const device of gateway.devices) {
      integrity(Object.hasOwn(state.devices, device) && state.devices[device].site === gateway.site,
        'gateway scope contains a foreign device');
    }
  }
}

function verifyStreamRecord(state, id, stream, record) {
  integrity(record.device === id && record.site === state.devices[id].site, 'record ownership mismatch');
  integrity(stream.records[record.sequence] === record, 'record sequence mismatch');
  integrity(record.digest === digest(record.envelope), 'record digest mismatch');
  if (record.status === 'staged') {
    integrity(record.releaseIndex === null && record.releasedAt === null, 'invalid staged record');
    integrity(record.sequence > stream.through, 'already released record is staged');
    integrity(Array.isArray(record.manifestIds) && record.manifestIds.length > 0,
      'staged record lacks a manifest promise');
    for (const manifestId of record.manifestIds) {
      integrity(Object.hasOwn(state.manifests, manifestId), 'staged record references a missing manifest');
    }
  }
}

function verifyInbox(state) {
  const ids = new Set();
  const indexes = new Set();
  let highestRecord = 0;
  for (const [id, stream] of Object.entries(state.streams)) {
    integrity(stream.device === id && Object.hasOwn(state.devices, id), 'invalid stream device');
    integrity(Number.isSafeInteger(stream.through) && stream.through >= 0, 'stream invalid watermark');
    const records = Object.values(stream.records).sort((a, b) => a.sequence - b.sequence);
    let through = 0;
    let pending = 0;
    let staged = 0;
    let previousCapture = null;
    for (const record of records) {
      integrity(record.id > 0 && !ids.has(record.id), 'duplicate record identity');
      ids.add(record.id);
      highestRecord = Math.max(highestRecord, record.id);
      verifyStreamRecord(state, id, stream, record);
      integrity(previousCapture === null || previousCapture <= record.capturedAt, 'capture order mismatch');
      previousCapture = record.capturedAt;
      if (record.status === 'released') {
        through++;
        integrity(record.sequence === through, 'released stream is not contiguous');
        const reference = state.released[record.releaseIndex - 1];
        integrity(reference && reference.kind === 'record' && reference.device === id
          && reference.sequence === record.sequence, 'release reference mismatch');
        integrity(!indexes.has(record.releaseIndex), 'duplicate release index');
        indexes.add(record.releaseIndex);
      } else if (record.status === 'pending') {
        pending++;
        integrity(record.releaseIndex === null && record.releasedAt === null,
          'invalid pending record');
        integrity(record.sequence > stream.through + 1, 'contiguous record unexpectedly pending');
      } else {
        integrity(record.status === 'staged', 'unknown record status');
        staged++;
      }
    }
    integrity(through === stream.through && pending === stream.pending && staged === stream.staged,
      'stream count mismatch');
    const tail = stream.records[stream.through];
    integrity(stream.lastCapturedAt === (tail?.capturedAt ?? null), 'stream last capture mismatch');
  }
  integrity(highestRecord + 1 === state.nextRecord && ids.size === highestRecord, 'record counter mismatch');

  let attemptId = 1;
  for (const attempt of state.attempts) {
    integrity(attempt.id === attemptId++, 'attempt sequence mismatch');
    if (attempt.recordId !== undefined) {
      const stream = state.streams[attempt.summary.device];
      const record = stream?.records[attempt.summary.sequence];
      integrity(record?.id === attempt.recordId && record.digest === attempt.summary.digest,
        'attempt record mismatch');
    }
    if (attempt.quarantined) {
      const item = state.quarantine[attempt.id];
      integrity(item && item.attemptId === attempt.id && digest(item.envelope) === attempt.summary.digest,
        'quarantine reference mismatch');
    }
  }
  integrity(attemptId === state.nextAttempt, 'attempt counter mismatch');
  for (const key of Object.keys(state.quarantine)) {
    const attempt = state.attempts[Number(key) - 1];
    integrity(attempt?.quarantined, 'orphaned quarantine record');
  }
}

function verifyAggregation(state) {
  for (const [id, manifest] of Object.entries(state.manifests)) {
    integrity(manifest.id === id && id === digest(manifest.envelope.body), 'manifest identity mismatch');
    integrity(Object.hasOwn(state.gateways, manifest.gateway), 'manifest gateway is unknown');
    const gateway = state.gateways[manifest.gateway];
    integrity(manifest.site === gateway.site && manifest.site === manifest.envelope.body.site,
      'manifest site mismatch');
    integrity(manifest.envelope.body.gateway === manifest.gateway, 'manifest gateway body mismatch');
    integrity(manifest.keyId === manifest.envelope.body.keyId, 'manifest key mismatch');
    integrity(Array.isArray(manifest.entries) && manifest.entries.length > 0, 'manifest has no entries');
    const promised = manifest.envelope.body.entries;
    integrity(promised.length === manifest.entries.length, 'manifest entry count mismatch');
    let verified = 0;
    for (const [index, entry] of manifest.entries.entries()) {
      integrity(promised[index].device === entry.device && promised[index].sequence === entry.sequence
        && promised[index].digest === entry.digest, 'manifest entry promise mismatch');
      if (entry.status === 'verified') {
        verified++;
        const record = state.streams[entry.device]?.records[entry.sequence];
        integrity(record && record.id === entry.recordId && record.digest === entry.digest,
          'verified manifest entry lacks its original');
        integrity(record.status === 'released' || record.status === 'staged' || record.status === 'pending',
          'verified manifest entry original is not trusted');
        if (record.status === 'staged') {
          integrity(record.manifestIds.includes(id), 'staged original does not name its manifest');
        }
      } else {
        integrity(entry.status === 'waiting' || entry.status === 'conflicted', 'unknown manifest entry status');
        integrity(entry.recordId === null, 'unverified manifest entry names a record');
        if (entry.status === 'waiting') {
          const record = state.streams[entry.device]?.records[entry.sequence];
          integrity(!record || record.digest !== entry.digest, 'waiting entry already has a matching original');
        } else {
          integrity(typeof entry.failedReason === 'string', 'conflicted entry lacks a reason');
        }
      }
    }
    if (manifest.status === 'incomplete') {
      integrity(manifest.completedAt === null && manifest.publishedAt === null
        && manifest.releaseIndex === null && verified < manifest.entries.length,
      'incomplete manifest state mismatch');
    } else {
      integrity(manifest.status === 'complete' && verified === manifest.entries.length
        && Number.isSafeInteger(manifest.completedAt), 'complete manifest state mismatch');
      if (manifest.releaseIndex !== null) {
        const reference = state.released[manifest.releaseIndex - 1];
        integrity(reference && reference.kind === 'manifest' && reference.manifestId === id,
          'manifest release reference mismatch');
        integrity(manifest.publishedAt === reference.publishedAt, 'manifest publication time mismatch');
      } else {
        integrity(manifest.publishedAt === null, 'unpublished manifest has a time');
      }
    }
  }
}

function verifyDelivery(state) {
  const indexes = new Set();
  for (const [position, publication] of state.released.entries()) {
    integrity(publication.releaseIndex === position + 1 && !indexes.has(publication.releaseIndex),
      'release index mismatch');
    indexes.add(publication.releaseIndex);
    integrity(publication.kind === 'record' || publication.kind === 'manifest', 'unknown release kind');
    if (publication.kind === 'record') {
      const record = state.streams[publication.device]?.records[publication.sequence];
      integrity(record && record.status === 'released' && Number.isSafeInteger(record.releaseIndex)
        && record.releaseIndex === publication.releaseIndex, 'record release mismatch');
      integrity(publication.releasedAt === record.releasedAt, 'record release time mismatch');
    } else {
      const manifest = state.manifests[publication.manifestId];
      integrity(manifest?.status === 'complete' && manifest.releaseIndex === publication.releaseIndex,
        'manifest release mismatch');
      integrity(publication.publishedAt === manifest.publishedAt, 'manifest publication time mismatch');
    }
  }
  integrity(indexes.size === state.released.length && state.nextRelease === state.released.length + 1,
    'release counter mismatch');

  for (const [key, subscription] of Object.entries(state.subscriptions)) {
    integrity(subscription.id === key && subscription.sites.every((id) => Object.hasOwn(state.sites, id)),
      'subscription identity mismatch');
    let cursor = 0;
    for (const receipt of subscription.receipts) {
      const lease = state.leases[receipt.leaseId];
      integrity(lease?.status === 'acknowledged' && lease.subscription === subscription.id
        && digest(lease.receipt) === digest(receipt), 'receipt lease mismatch');
      integrity(receipt.previousCursor === cursor && receipt.cursor > cursor, 'receipt cursor mismatch');
      cursor = receipt.cursor;
    }
    integrity(subscription.cursor === cursor && cursor <= state.released.length, 'subscription cursor mismatch');
    if (subscription.activeLease !== null) {
      const lease = state.leases[subscription.activeLease];
      integrity(subscription.active && lease?.subscription === key && lease.status === 'active'
        && lease.from === cursor && lease.revision === subscription.revision, 'active lease mismatch');
    }
  }
  for (const [key, lease] of Object.entries(state.leases)) {
    const subscription = state.subscriptions[lease.subscription];
    integrity(lease.id === key && subscription, 'lease identity mismatch');
    integrity(lease.through > lease.from && (lease.items.length + lease.aggregations.length) > 0
      && lease.manifest === digest({ items: lease.items, aggregations: lease.aggregations }),
    'lease manifest mismatch');
    // Each member points at its own immutable release slot; a manifest
    // publication may sit between ordinary records inside one lease.
    const seen = new Set();
    let boundary = lease.from;
    for (const item of lease.items) {
      const record = state.streams[item.device]?.records[item.sequence];
      integrity(record && record.id === item.recordId && record.site === item.site
        && record.digest === item.digest && record.releaseIndex === item.releaseIndex
        && record.status === 'released', 'lease record mismatch');
      integrity(item.releaseIndex > lease.from && !seen.has(item.releaseIndex), 'lease order mismatch');
      seen.add(item.releaseIndex);
      boundary = Math.max(boundary, item.releaseIndex);
    }
    for (const aggregation of lease.aggregations) {
      const manifest = state.manifests[aggregation.manifestId];
      integrity(manifest?.status === 'complete' && manifest.releaseIndex === aggregation.releaseIndex,
        'lease aggregation mismatch');
      integrity(aggregation.entries.length === manifest.entries.length, 'lease aggregation entry mismatch');
      integrity(aggregation.manifest === digest({ manifestId: aggregation.manifestId,
        entries: aggregation.entries }), 'lease aggregation manifest mismatch');
      for (const [index, entry] of aggregation.entries.entries()) {
        const promised = manifest.entries[index];
        const record = state.streams[promised.device]?.records[promised.sequence];
        integrity(entry.device === promised.device && entry.sequence === promised.sequence
          && entry.digest === promised.digest && entry.recordId === promised.recordId,
        'lease aggregation original mismatch');
        integrity(record && record.status === 'released' && record.digest === entry.digest,
          'lease aggregation original is unreleased');
      }
      integrity(aggregation.releaseIndex > lease.from && !seen.has(aggregation.releaseIndex),
        'lease aggregation order mismatch');
      seen.add(aggregation.releaseIndex);
      boundary = Math.max(boundary, aggregation.releaseIndex);
    }
    integrity(boundary === lease.through, 'lease boundary mismatch');
    if (lease.status === 'active') {
      integrity(subscription.activeLease === key, 'active lease is unreferenced');
    } else if (lease.status === 'acknowledged') {
      integrity(subscription.receipts.some((receipt) => receipt.leaseId === key), 'acknowledged lease missing receipt');
    } else {
      integrity(lease.status === 'cancelled', 'unknown lease status');
    }
  }
}

export function verifyState(state) {
  integrity(state && state.version === 1, 'unsupported state format');
  verifyTrust(state);
  verifyInbox(state);
  verifyAggregation(state);
  verifyDelivery(state);
  verifyAudit(state);
  return state;
}
