import { summarize, validateEnvelope } from '../protocol/envelope.js';
import { digest } from '../protocol/canonical.js';
import {
  validateManifest, summarizeManifest, validateAggregatedEnvelope,
} from '../protocol/aggregation.js';
import { clone, identifier, integer, lookup, requireCondition } from '../protocol/validation.js';

function manifestCounts(manifest) {
  const counts = { verified: 0, waiting: 0, conflicted: 0 };
  for (const entry of manifest.entries) {
    counts[entry.status]++;
  }
  return counts;
}

export class Inbox {
  constructor(state, registry) {
    this.state = state;
    this.registry = registry;
  }

  streamFor(device) {
    if (!Object.hasOwn(this.state.streams, device)) {
      this.state.streams[device] = {
        device,
        through: 0,
        lastCapturedAt: null,
        records: {},
        pending: 0,
        staged: 0,
      };
    }
    return this.state.streams[device];
  }

  recordAttempt(summary, decision, now, meta = {}) {
    const entry = {
      id: this.state.nextAttempt++,
      receivedAt: now,
      kind: meta.kind ?? 'device',
      summary: clone(summary),
      ...clone(decision),
    };
    if (meta.gateway !== undefined) {
      entry.gateway = meta.gateway;
    }
    if (meta.manifestId !== undefined) {
      entry.manifestId = meta.manifestId;
    }
    this.state.attempts.push(entry);
    return clone(entry);
  }

  rejected(summary, reason, now, evidence, original, meta = {}) {
    const result = { outcome: 'rejected', reason };
    if (evidence) {
      result.evidence = evidence;
      result.quarantined = true;
    }
    const attempt = this.recordAttempt(summary, result, now, meta);
    if (original && evidence) {
      this.state.quarantine[attempt.id] = {
        attemptId: attempt.id,
        kind: meta.kind ?? 'device',
        envelope: clone(original),
        evidence: clone(evidence),
        reason,
      };
    }
    return attempt;
  }

  // Shared placement rules used for direct and gateway-transported originals.
  // A staged original occupies the sequence but is not deliverable yet.
  checkPlacement(summary, stream, rules) {
    const previous = stream?.records[summary.sequence];
    if (previous && previous.digest === summary.digest) {
      return { duplicate: previous };
    }
    if (previous) {
      return { reason: 'SEQUENCE_CONFLICT' };
    }
    const through = stream?.through ?? 0;
    const pending = stream?.pending ?? 0;
    if (summary.sequence <= through) {
      return { reason: 'SEQUENCE_ALREADY_CLOSED' };
    }
    const ahead = summary.sequence - through - 1;
    if (ahead > rules.maxGap) {
      return { reason: 'GAP_EXCEEDS_POLICY' };
    }
    if (ahead > 0 && pending >= rules.maxPending) {
      return { reason: 'PENDING_LIMIT_REACHED' };
    }
    const earlier = stream ? this.neighbor(stream, summary.sequence, -1) : undefined;
    const later = stream ? this.neighbor(stream, summary.sequence, 1) : undefined;
    if ((earlier && earlier.capturedAt > summary.capturedAt)
        || (later && later.capturedAt < summary.capturedAt)) {
      return { reason: 'CAPTURE_ORDER_CONFLICT' };
    }
    return { ok: true };
  }

  ingest(envelope, now) {
    validateEnvelope(envelope);
    const summary = summarize(envelope);
    const stream = this.state.streams[summary.device];
    const previous = stream?.records[summary.sequence];
    if (previous && previous.digest === summary.digest) {
      const updated = this.applyRecord(summary.device, summary.sequence, previous, now);
      const { released } = this.settle(now, updated);
      const result = { outcome: 'duplicate', recordId: previous.id, status: previous.status };
      if (released.length) {
        result.released = released;
      }
      return this.recordAttempt(summary, result, now);
    }

    const auth = this.registry.inspect(envelope, now);
    if (!auth.allowed) {
      return this.rejected(summary, auth.reason, now, auth.evidence, envelope);
    }
    if (previous) {
      return this.rejected(summary, 'SEQUENCE_CONFLICT', now, auth.evidence, envelope);
    }
    const placement = this.checkPlacement(summary, stream, auth.rules);
    if (!placement.ok) {
      return this.rejected(summary, placement.reason, now, auth.evidence, envelope);
    }

    const current = this.streamFor(summary.device);
    const record = {
      ...summary,
      id: this.state.nextRecord++,
      receivedAt: now,
      envelope: clone(envelope),
      evidence: clone(auth.evidence),
      status: 'pending',
      releasedAt: null,
      releaseIndex: null,
    };
    current.records[record.sequence] = record;
    current.pending++;
    const updated = this.applyRecord(summary.device, summary.sequence, record, now);
    const { released } = this.settle(now, updated);
    return this.recordAttempt(summary, {
      outcome: 'accepted',
      recordId: record.id,
      status: record.status,
      evidence: record.evidence,
      released,
    }, now);
  }

  neighbor(stream, sequence, direction) {
    let result;
    for (const record of Object.values(stream.records)) {
      if (direction === -1 && record.sequence < sequence
          && (!result || record.sequence > result.sequence)) {
        result = record;
      }
      if (direction === 1 && record.sequence > sequence
          && (!result || record.sequence < result.sequence)) {
        result = record;
      }
    }
    return result;
  }

  // Applies an accepted original to every manifest that promised its digest.
  // A different already-accepted original at the same device sequence makes
  // that manifest entry permanently unfulfillable, never trusted.
  applyRecord(device, sequence, record, now) {
    const updated = [];
    for (const manifest of Object.values(this.state.manifests)) {
      if (manifest.status !== 'incomplete') {
        continue;
      }
      for (const entry of manifest.entries) {
        if (entry.device !== device || entry.sequence !== sequence || entry.status === 'conflicted') {
          continue;
        }
        if (entry.digest === record.digest) {
          if (entry.status !== 'verified') {
            entry.status = 'verified';
            entry.recordId = record.id;
            entry.evidence = clone(record.evidence);
            updated.push(manifest);
          }
        } else if (entry.status === 'waiting') {
          entry.status = 'conflicted';
          entry.failedReason = 'ACCEPTED_ORIGINAL_DIFFERS';
          updated.push(manifest);
        }
      }
    }
    return updated;
  }

  promote(manifests, now) {
    const completed = [];
    for (const manifest of manifests) {
      if (manifest.status !== 'incomplete' || !this.allVerified(manifest)) {
        continue;
      }
      manifest.status = 'complete';
      manifest.completedAt = now;
      completed.push(manifest);
    }
    return completed;
  }

  allVerified(manifest) {
    return manifest.entries.every((entry) => entry.status === 'verified');
  }

  // Releases contiguous trusted prefixes for every affected stream, then
  // publishes any complete manifest whose promised originals are all released.
  // Completing manifests can unblock staged originals in any device stream, so
  // all streams are considered when at least one manifest has just completed.
  settle(now, promoted = [], extra = []) {
    this.promote(promoted, now);
    const released = [];
    const devices = new Set();
    for (const manifest of Object.values(this.state.manifests)) {
      if (manifest.status === 'complete' && manifest.releaseIndex === null) {
        for (const entry of manifest.entries) {
          devices.add(entry.device);
        }
      }
    }
    for (const id of devices) {
      const stream = this.state.streams[id];
      if (stream) {
        released.push(...this.releaseContiguous(stream, now));
      }
    }
    // Newly released originals may publish complete manifests; publishing in
    // turn may release more, so repeat until nothing changes.
    const published = [];
    while (true) {
      published.push(...this.publish(now));
      const extraRelease = [];
      for (const stream of Object.values(this.state.streams)) {
        extraRelease.push(...this.releaseContiguous(stream, now));
      }
      if (!extraRelease.length) {
        break;
      }
      released.push(...extraRelease);
    }
    return { released: extra.concat(released), published };
  }

  stagedEligible(record) {
    return (record.manifestIds ?? []).some((id) => this.state.manifests[id]?.status === 'complete');
  }

  releaseContiguous(stream, now) {
    const released = [];
    let next = stream.records[stream.through + 1];
    while (next && (next.status === 'pending'
      || (next.status === 'staged' && this.stagedEligible(next)))) {
      const wasStaged = next.status === 'staged';
      next.status = 'released';
      next.releasedAt = now;
      next.releaseIndex = this.state.nextRelease++;
      stream.through = next.sequence;
      if (wasStaged) {
        stream.staged--;
      } else {
        stream.pending--;
      }
      stream.lastCapturedAt = next.capturedAt;
      this.state.released.push({
        kind: 'record',
        recordId: next.id,
        device: stream.device,
        site: next.site,
        sequence: next.sequence,
        digest: next.digest,
        releaseIndex: next.releaseIndex,
        releasedAt: now,
      });
      released.push({
        recordId: next.id,
        sequence: next.sequence,
        releaseIndex: next.releaseIndex,
      });
      next = stream.records[stream.through + 1];
    }
    return released;
  }

  // A complete manifest may only be published after every promised original
  // is itself released in a trusted contiguous stream.
  publish(now) {
    const published = [];
    const candidates = Object.values(this.state.manifests)
      .filter((manifest) => manifest.status === 'complete' && manifest.releaseIndex === null)
      .sort((a, b) => a.completedAt - b.completedAt || a.id.localeCompare(b.id));
    for (const manifest of candidates) {
      const ready = manifest.entries.every((entry) => {
        const record = this.state.streams[entry.device]?.records[entry.sequence];
        return record && record.status === 'released' && record.digest === entry.digest;
      });
      if (!ready) {
        continue;
      }
      manifest.releaseIndex = this.state.nextRelease++;
      manifest.publishedAt = now;
      this.state.released.push({
        kind: 'manifest',
        manifestId: manifest.id,
        gateway: manifest.gateway,
        site: manifest.site,
        releaseIndex: manifest.releaseIndex,
        publishedAt: now,
        entries: manifest.entries.map((entry) => ({
          recordId: entry.recordId,
          device: entry.device,
          site: this.state.streams[entry.device].records[entry.sequence].site,
          sequence: entry.sequence,
          digest: entry.digest,
        })),
      });
      published.push({
        manifestId: manifest.id,
        releaseIndex: manifest.releaseIndex,
        site: manifest.site,
      });
    }
    return published;
  }

  candidateManifests(gateway, device, sequence, originalDigest) {
    const matching = [];
    const foreign = [];
    for (const manifest of Object.values(this.state.manifests)) {
      if (manifest.gateway !== gateway) {
        continue;
      }
      for (const entry of manifest.entries) {
        if (entry.device !== device || entry.sequence !== sequence) {
          continue;
        }
        if (entry.digest === originalDigest) {
          matching.push({ manifest, entry });
        } else {
          foreign.push({ manifest, entry });
        }
      }
    }
    return { matching, foreign };
  }

  ingestManifest(manifest, now) {
    validateManifest(manifest);
    const summary = summarizeManifest(manifest);
    const manifestId = digest(manifest.body);
    const existing = this.state.manifests[manifestId];
    if (existing) {
      const published = this.publish(now);
      return this.recordAttempt(summary, {
        outcome: 'duplicate',
        manifestId,
        status: existing.status,
        counts: manifestCounts(existing),
        published,
      }, now, { kind: 'manifest', gateway: summary.gateway, manifestId });
    }

    const auth = this.registry.inspectManifest(manifest, now);
    if (!auth.allowed) {
      return this.rejected(summary, auth.reason, now, auth.evidence, manifest, {
        kind: 'manifest', gateway: summary.gateway,
      });
    }
    const record = {
      id: manifestId,
      gateway: summary.gateway,
      site: summary.site,
      keyId: manifest.body.keyId,
      devices: clone(manifest.body.devices),
      entries: manifest.body.entries.map((entry) => ({
        device: entry.device,
        sequence: entry.sequence,
        digest: entry.digest,
        status: 'waiting',
        recordId: null,
        evidence: null,
        failedReason: null,
      })),
      envelope: clone(manifest),
      evidence: clone(auth.evidence),
      receivedAt: now,
      completedAt: null,
      publishedAt: null,
      releaseIndex: null,
      status: 'incomplete',
    };
    this.state.manifests[manifestId] = record;

    // Originals may already have arrived directly or through another manifest.
    for (const entry of record.entries) {
      const stream = this.state.streams[entry.device];
      const original = stream?.records[entry.sequence];
      if (original && original.digest === entry.digest) {
        entry.status = 'verified';
        entry.recordId = original.id;
        entry.evidence = clone(original.evidence);
      } else if (original) {
        entry.status = 'conflicted';
        entry.failedReason = 'ACCEPTED_ORIGINAL_DIFFERS';
      }
    }
    const settled = this.settle(now, [record]);
    return this.recordAttempt(summary, {
      outcome: 'accepted',
      manifestId,
      status: record.status,
      counts: manifestCounts(record),
      released: settled.released,
      published: settled.published,
    }, now, { kind: 'manifest', gateway: summary.gateway, manifestId });
  }

  // A gateway-transported original is staged only when it matches a signed
  // manifest promise and passes the same device signature and policy checks
  // as a direct original.
  ingestAggregated(envelope, now) {
    validateAggregatedEnvelope(envelope, envelope.gateway);
    const original = { body: envelope.body, signature: envelope.signature };
    validateEnvelope(original);
    const summary = summarize(original);
    const stream = this.state.streams[summary.device];
    const previous = stream?.records[summary.sequence];
    const gateway = this.state.gateways[envelope.gateway];
    if (!gateway) {
      return this.recordAttempt(summary, { outcome: 'rejected', reason: 'UNKNOWN_GATEWAY' }, now,
        { kind: 'aggregated', gateway: envelope.gateway });
    }

    const { matching, foreign } = this.candidateManifests(
      envelope.gateway, summary.device, summary.sequence, summary.digest,
    );
    const open = matching.filter(({ manifest }) => manifest.status === 'incomplete');
    if (!matching.length) {
      const reason = foreign.length ? 'MANIFEST_DIGEST_MISMATCH' : 'NO_MATCHING_MANIFEST';
      return this.recordAttempt(summary, { outcome: 'rejected', reason }, now,
        { kind: 'aggregated', gateway: envelope.gateway });
    }

    if (previous && previous.digest === summary.digest) {
      const updated = this.applyRecord(summary.device, summary.sequence, previous, now);
      const settled = this.settle(now, updated);
      const result = {
        outcome: 'duplicate',
        recordId: previous.id,
        status: previous.status,
        gateway: envelope.gateway,
        manifestIds: open.filter(({ entry }) => entry.status !== 'conflicted').map(({ manifest }) => manifest.id),
      };
      if (settled.released.length) {
        result.released = settled.released;
      }
      if (settled.published.length) {
        result.published = settled.published;
      }
      return this.recordAttempt(summary, result, now, { kind: 'aggregated', gateway: envelope.gateway });
    }

    const auth = this.registry.inspectAggregated(original, gateway, now);
    if (!auth.allowed) {
      return this.rejected(summary, auth.reason, now, auth.evidence, original, {
        kind: 'aggregated', gateway: envelope.gateway,
      });
    }

    if (previous) {
      const touched = this.conflict(open, 'ACCEPTED_ORIGINAL_DIFFERS');
      const settled = this.settle(now, touched);
      const result = { outcome: 'rejected', reason: 'SEQUENCE_CONFLICT' };
      if (auth.evidence) {
        result.evidence = auth.evidence;
        result.quarantined = true;
      }
      if (settled.released.length) {
        result.released = settled.released;
      }
      if (settled.published.length) {
        result.published = settled.published;
      }
      const attempt = this.recordAttempt(summary, result, now, {
        kind: 'aggregated', gateway: envelope.gateway,
      });
      this.state.quarantine[attempt.id] = {
        attemptId: attempt.id, kind: 'aggregated',
        envelope: clone(original), gateway: envelope.gateway,
        evidence: clone(auth.evidence), reason: result.reason,
      };
      return attempt;
    }

    const placement = this.checkPlacement(summary, stream, auth.rules);
    if (!placement.ok) {
      const terminal = placement.reason === 'SEQUENCE_ALREADY_CLOSED';
      const touched = terminal ? this.conflict(open, placement.reason) : [];
      const settled = this.settle(now, touched);
      const result = { outcome: 'rejected', reason: placement.reason };
      if (auth.evidence) {
        result.evidence = auth.evidence;
      }
      if (settled.released.length) {
        result.released = settled.released;
      }
      if (settled.published.length) {
        result.published = settled.published;
      }
      const attempt = this.recordAttempt(summary, result, now, {
        kind: 'aggregated', gateway: envelope.gateway,
      });
      if (auth.evidence) {
        this.state.quarantine[attempt.id] = {
          attemptId: attempt.id, kind: 'aggregated',
          envelope: clone(original), gateway: envelope.gateway,
          evidence: clone(auth.evidence), reason: placement.reason,
        };
      }
      return attempt;
    }
    if (!open.length) {
      const reason = 'MANIFEST_ALREADY_RESOLVED';
      return this.recordAttempt(summary, { outcome: 'rejected', reason }, now,
        { kind: 'aggregated', gateway: envelope.gateway });
    }

    const current = this.streamFor(summary.device);
    const manifestIds = open.filter(({ entry }) => entry.status === 'waiting')
      .map(({ manifest }) => manifest.id);
    const record = {
      ...summary,
      id: this.state.nextRecord++,
      receivedAt: now,
      envelope: clone(original),
      gateway: envelope.gateway,
      evidence: clone(auth.evidence),
      status: 'staged',
      releasedAt: null,
      releaseIndex: null,
      manifestIds,
    };
    current.records[record.sequence] = record;
    current.staged++;
    const updated = this.applyRecord(summary.device, summary.sequence, record, now);
    const settled = this.settle(now, updated);
    return this.recordAttempt(summary, {
      outcome: 'accepted',
      recordId: record.id,
      status: record.status,
      evidence: record.evidence,
      gateway: envelope.gateway,
      manifestIds,
      released: settled.released,
      published: settled.published,
    }, now, { kind: 'aggregated', gateway: envelope.gateway });
  }

  conflict(pairs, reason) {
    const touched = [];
    for (const { manifest, entry } of pairs) {
      if (entry.status === 'waiting') {
        entry.status = 'conflicted';
        entry.failedReason = reason;
        touched.push(manifest);
      }
    }
    return touched;
  }

  manifest(id) {
    return clone(lookup(this.state.manifests, id, 'aggregation manifest'));
  }

  manifests() {
    return Object.values(this.state.manifests)
      .map((manifest) => ({
        id: manifest.id,
        gateway: manifest.gateway,
        site: manifest.site,
        status: manifest.status,
        counts: manifestCounts(manifest),
        receivedAt: manifest.receivedAt,
        completedAt: manifest.completedAt,
        publishedAt: manifest.publishedAt,
        releaseIndex: manifest.releaseIndex,
      }))
      .sort((a, b) => a.receivedAt - b.receivedAt || a.id.localeCompare(b.id));
  }

  progress(device) {
    identifier(device, 'device');
    this.registry.device(device);
    const stream = this.state.streams[device];
    if (!stream) {
      return { device, through: 0, pending: [], missing: [], lastCapturedAt: null };
    }
    const pending = Object.values(stream.records)
      .filter((record) => record.status === 'pending')
      .map((record) => record.sequence)
      .sort((a, b) => a - b);
    const missing = [];
    let cursor = stream.through + 1;
    for (const seq of pending) {
      if (cursor < seq) {
        missing.push({ from: cursor, to: seq - 1 });
      }
      cursor = seq + 1;
    }
    return { device, through: stream.through, pending, missing, lastCapturedAt: stream.lastCapturedAt };
  }

  record(device, sequence) {
    identifier(device, 'device');
    integer(sequence, 'sequence', 1);
    const stream = lookup(this.state.streams, device, 'device stream');
    return clone(lookup(stream.records, sequence, 'record'));
  }

  releasedAfter(index, sites, maximum) {
    integer(index, 'release index');
    integer(maximum, 'maximum', 1, 1000);
    const siteSet = new Set(sites);
    const result = [];
    for (let offset = index; offset < this.state.released.length; offset++) {
      const publication = this.state.released[offset];
      if (!siteSet.has(publication.site)) {
        continue;
      }
      if (publication.kind === 'manifest') {
        const manifest = this.state.manifests[publication.manifestId];
        result.push({
          kind: 'manifest',
          manifestId: manifest.id,
          gateway: manifest.gateway,
          site: manifest.site,
          releaseIndex: publication.releaseIndex,
          entries: clone(publication.entries),
        });
      } else {
        const stream = this.state.streams[publication.device];
        const record = stream.records[publication.sequence];
        result.push({
          kind: 'record',
          recordId: record.id,
          device: record.device,
          site: record.site,
          sequence: record.sequence,
          digest: record.digest,
          releaseIndex: record.releaseIndex,
        });
      }
      if (result.length === maximum) {
        break;
      }
    }
    return result;
  }

  deliverySites(publication) {
    if (publication.kind !== 'manifest') {
      return [publication.site];
    }
    return [...new Set(publication.entries.map((entry) => entry.site))];
  }

  aggregationVisible(publication, sites) {
    return this.deliverySites(publication).every((site) => sites.includes(site));
  }

  counts(manifest) {
    return manifestCounts(manifest);
  }

  attempts(query = {}) {
    if (query.device !== undefined) {
      identifier(query.device, 'device');
    }
    if (query.outcome !== undefined) {
      requireCondition(['accepted', 'rejected', 'duplicate'].includes(query.outcome),
        'INVALID_INPUT', 'invalid outcome filter');
    }
    const after = query.after ?? 0;
    const limit = query.limit ?? 100;
    integer(after, 'after');
    integer(limit, 'limit', 1, 1000);
    return this.state.attempts
      .filter((item) => item.id > after && (query.device === undefined || item.summary.device === query.device)
        && (query.outcome === undefined || item.outcome === query.outcome))
      .slice(0, limit)
      .map(clone);
  }

  quarantine(id) {
    integer(id, 'attempt id', 1);
    return clone(lookup(this.state.quarantine, id, 'quarantined envelope'));
  }

  status() {
    const counter = { accepted: 0, rejected: 0, duplicate: 0 };
    const reasons = {};
    for (const attempt of this.state.attempts) {
      counter[attempt.outcome]++;
      if (attempt.reason) {
        reasons[attempt.reason] = (reasons[attempt.reason] ?? 0) + 1;
      }
    }
    const streams = Object.keys(this.state.streams).sort().map((device) => this.progress(device));
    const manifestList = Object.values(this.state.manifests);
    const releasedRecords = this.state.released.filter((publication) => publication.kind === 'record').length;
    return {
      attempts: counter,
      rejectionReasons: reasons,
      quarantined: Object.keys(this.state.quarantine).length,
      released: releasedRecords,
      staged: streams.reduce((sum, stream) => sum + this.stagedFor(stream.device), 0),
      aggregations: {
        total: manifestList.length,
        complete: manifestList.filter((manifest) => manifest.status === 'complete').length,
        published: manifestList.filter((manifest) => manifest.releaseIndex !== null).length,
      },
      streams,
    };
  }

  stagedFor(device) {
    return this.state.streams[device]?.staged ?? 0;
  }
}
