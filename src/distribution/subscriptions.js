import { randomUUID } from 'node:crypto';
import { digest } from '../protocol/canonical.js';
import {
  fields, identifier, integer, text, uniqueIdentifiers, lookup, requireCondition, clone,
} from '../protocol/validation.js';

const MAX_LEASE_MS = 60 * 60 * 1000;
const MAX_RECORDS_PER_LEASE = 1000;

export class Subscriptions {
  constructor(state, registry, inbox) {
    this.state = state;
    this.registry = registry;
    this.inbox = inbox;
  }

  validateSites(sites) {
    const normalized = uniqueIdentifiers(sites, 'sites', 1, 200).sort();
    for (const id of normalized) {
      requireCondition(this.registry.site(id).active, 'CONFLICT', 'site is disabled', { site: id });
    }
    return normalized;
  }

  register(input, now) {
    fields(input, ['id', 'label', 'sites']);
    const id = identifier(input.id, 'subscription');
    text(input.label, 'label');
    requireCondition(!Object.hasOwn(this.state.subscriptions, id), 'CONFLICT', 'subscription already exists');
    const subscription = {
      id,
      label: input.label,
      sites: this.validateSites(input.sites),
      revision: 1,
      active: true,
      createdAt: now,
      changedAt: now,
      cursor: 0,
      activeLease: null,
      receipts: [],
    };
    this.state.subscriptions[id] = subscription;
    return clone(subscription);
  }

  find(id) {
    return lookup(this.state.subscriptions, identifier(id, 'subscription'), 'subscription');
  }

  get(id) {
    return clone(this.find(id));
  }

  list() {
    return Object.values(this.state.subscriptions)
      .map(clone)
      .sort((a, b) => a.id.localeCompare(b.id));
  }

  changeScope(input, now) {
    fields(input, ['id', 'expectedRevision', 'sites']);
    const subscription = this.find(input.id);
    integer(input.expectedRevision, 'expectedRevision', 1);
    requireCondition(subscription.active && subscription.revision === input.expectedRevision,
      'CONFLICT', 'subscription state changed');
    const sites = this.validateSites(input.sites);
    // A subscription may narrow its scope. Adding sites requires a new subscription
    // with a separate historical cursor so earlier eligible records cannot be skipped.
    requireCondition(sites.every((site) => subscription.sites.includes(site)),
      'CONFLICT', 'scope can only be narrowed; use a new subscription to add sites');
    this.cancelActive(subscription, now, 'SCOPE_CHANGED');
    subscription.sites = sites;
    subscription.revision++;
    subscription.changedAt = now;
    return clone(subscription);
  }

  deactivate(input, now) {
    fields(input, ['id', 'expectedRevision', 'reason']);
    const subscription = this.find(input.id);
    integer(input.expectedRevision, 'expectedRevision', 1);
    text(input.reason, 'reason');
    requireCondition(subscription.active && subscription.revision === input.expectedRevision,
      'CONFLICT', 'subscription state changed');
    this.cancelActive(subscription, now, 'SUBSCRIPTION_DISABLED');
    subscription.active = false;
    subscription.disabledReason = input.reason;
    subscription.changedAt = now;
    subscription.revision++;
    return clone(subscription);
  }

  effectiveSites(subscription) {
    return subscription.sites.filter((id) => this.registry.site(id).active);
  }

  onSiteDisabled(site, now) {
    const invalidated = [];
    for (const subscription of Object.values(this.state.subscriptions)) {
      const lease = this.active(subscription);
      if (lease && this.leaseTouchesSite(lease, site)) {
        this.cancelActive(subscription, now, 'SITE_DISABLED');
        invalidated.push(subscription.id);
      }
    }
    return invalidated;
  }

  leaseTouchesSite(lease, site) {
    if (lease.items.some((item) => item.site === site)) {
      return true;
    }
    return lease.aggregations.some((aggregation) => {
      const manifest = this.state.manifests[aggregation.manifestId];
      return manifest && (manifest.site === site
        || manifest.entries.some((entry) => this.state.streams[entry.device]
          && this.state.streams[entry.device].records[entry.sequence].site === site));
    });
  }

  active(subscription) {
    return subscription.activeLease === null ? null
      : lookup(this.state.leases, subscription.activeLease, 'lease');
  }

  cancelActive(subscription, now, reason) {
    const lease = this.active(subscription);
    if (lease) {
      lease.status = 'cancelled';
      lease.finishedAt = now;
      lease.reason = reason;
      subscription.activeLease = null;
    }
  }

  expire(subscription, now) {
    const lease = this.active(subscription);
    if (lease && now >= lease.expiresAt) {
      this.cancelActive(subscription, now, 'LEASE_EXPIRED');
    }
  }

  lease(input, now) {
    fields(input, ['id', 'maximum', 'ttlMs']);
    const subscription = this.find(input.id);
    requireCondition(subscription.active, 'CONFLICT', 'subscription is disabled');
    integer(input.maximum, 'maximum', 1, MAX_RECORDS_PER_LEASE);
    integer(input.ttlMs, 'ttlMs', 1, MAX_LEASE_MS);
    this.expire(subscription, now);
    const active = this.active(subscription);
    if (active) {
      return this.materialize(active);
    }
    const sites = this.effectiveSites(subscription);
    const publications = this.inbox.releasedAfter(subscription.cursor, sites, input.maximum);
    if (!publications.length) {
      return { status: 'empty', id: subscription.id, cursor: subscription.cursor };
    }
    const items = publications
      .filter((publication) => publication.kind === 'record')
      .map((publication) => ({
        recordId: publication.recordId,
        device: publication.device,
        site: publication.site,
        sequence: publication.sequence,
        digest: publication.digest,
        releaseIndex: publication.releaseIndex,
      }));
    const aggregations = publications
      .filter((publication) => publication.kind === 'manifest')
      .map((publication) => {
        const entries = publication.entries.map((entry) => ({
          recordId: entry.recordId,
          device: entry.device,
          sequence: entry.sequence,
          digest: entry.digest,
          site: entry.site,
        }));
        return {
          manifestId: publication.manifestId,
          gateway: publication.gateway,
          site: publication.site,
          releaseIndex: publication.releaseIndex,
          entries,
          manifest: digest({ manifestId: publication.manifestId, entries }),
        };
      });
    const end = publications.at(-1).releaseIndex;
    const manifest = digest({ items, aggregations });
    const lease = {
      id: randomUUID(),
      subscription: subscription.id,
      revision: subscription.revision,
      from: subscription.cursor,
      through: end,
      createdAt: now,
      expiresAt: now + input.ttlMs,
      status: 'active',
      finishedAt: null,
      items,
      aggregations,
      manifest,
    };
    this.state.leases[lease.id] = lease;
    subscription.activeLease = lease.id;
    return this.materialize(lease);
  }

  materialize(lease) {
    const payload = [];
    for (const item of lease.items) {
      const record = this.inbox.record(item.device, item.sequence);
      requireCondition(record.digest === item.digest && record.status === 'released',
        'INTEGRITY_FAILURE', 'lease item no longer matches released telemetry');
      payload.push({
        ...item,
        evidence: record.evidence,
        envelope: record.envelope,
      });
    }
    const aggregation = [];
    for (const materialized of lease.aggregations) {
      const manifest = this.inbox.manifest(materialized.manifestId);
      requireCondition(manifest.status === 'complete' && manifest.releaseIndex === materialized.releaseIndex,
        'INTEGRITY_FAILURE', 'lease aggregation no longer matches a complete manifest');
      requireCondition(materialized.manifest === digest({
        manifestId: materialized.manifestId,
        entries: materialized.entries,
      }), 'INTEGRITY_FAILURE', 'lease aggregation manifest mismatch');
      const detail = this.detail(manifest);
      requireCondition(detail.entries.every((entry, index) => entry.recordId === materialized.entries[index].recordId
        && entry.digest === materialized.entries[index].digest),
      'INTEGRITY_FAILURE', 'lease aggregation originals changed');
      aggregation.push(detail);
    }
    return { ...clone(lease), payload, aggregation };
  }

  detail(manifest) {
    return {
      manifestId: manifest.id,
      gateway: manifest.gateway,
      site: manifest.site,
      revision: manifest.evidence.revision,
      keyFingerprint: manifest.evidence.keyFingerprint,
      status: manifest.status,
      counts: this.inbox.counts(manifest),
      receivedAt: manifest.receivedAt,
      completedAt: manifest.completedAt,
      publishedAt: manifest.publishedAt,
      releaseIndex: manifest.releaseIndex,
      signature: manifest.envelope.signature,
      manifestBody: clone(manifest.envelope.body),
      entries: manifest.entries.map((entry) => {
        const record = this.inbox.record(entry.device, entry.sequence);
        return {
          recordId: entry.recordId,
          device: entry.device,
          site: record.site,
          sequence: entry.sequence,
          digest: entry.digest,
          status: entry.status,
          releaseIndex: record.releaseIndex,
          evidence: clone(entry.evidence),
          envelope: clone(record.envelope),
        };
      }),
    };
  }

  ack(input, now) {
    fields(input, ['id', 'leaseId', 'manifest']);
    const subscription = this.find(input.id);
    identifier(input.leaseId, 'lease id');
    const lease = lookup(this.state.leases, input.leaseId, 'lease');
    requireCondition(lease.subscription === subscription.id, 'FORBIDDEN', 'lease belongs to another subscription');
    requireCondition(input.manifest === lease.manifest, 'CONFLICT', 'manifest does not match the lease');
    if (lease.status === 'acknowledged') {
      return clone(lease.receipt);
    }
    this.expire(subscription, now);
    requireCondition(subscription.active && lease.status === 'active'
      && subscription.activeLease === lease.id && subscription.revision === lease.revision
      && subscription.cursor === lease.from,
    'CONFLICT', 'lease no longer acknowledgeable');
    const sites = this.effectiveSites(subscription);
    requireCondition(lease.items.every((item) => sites.includes(item.site)),
      'FORBIDDEN', 'lease contains inaccessible site');
    for (const aggregation of lease.aggregations) {
      const publication = {
        kind: 'manifest',
        releaseIndex: aggregation.releaseIndex,
        entries: aggregation.entries,
      };
      requireCondition(this.inbox.aggregationVisible(publication, sites),
        'FORBIDDEN', 'lease aggregation is not fully accessible');
    }
    const receipt = {
      subscription: subscription.id,
      leaseId: lease.id,
      manifest: lease.manifest,
      previousCursor: subscription.cursor,
      cursor: lease.through,
      received: lease.items.length,
      aggregations: lease.aggregations.map((aggregation) => ({
        manifestId: aggregation.manifestId,
        gateway: aggregation.gateway,
        site: aggregation.site,
        revision: this.inbox.manifest(aggregation.manifestId).evidence.revision,
        keyFingerprint: this.inbox.manifest(aggregation.manifestId).evidence.keyFingerprint,
        manifest: aggregation.manifest,
        entries: aggregation.entries.length,
      })),
      acknowledgedAt: now,
    };
    subscription.cursor = lease.through;
    subscription.activeLease = null;
    subscription.receipts.push(clone(receipt));
    lease.status = 'acknowledged';
    lease.finishedAt = now;
    lease.receipt = receipt;
    return clone(receipt);
  }

  abandon(input, now) {
    fields(input, ['id', 'leaseId']);
    const subscription = this.find(input.id);
    const lease = lookup(this.state.leases, identifier(input.leaseId, 'leaseId'), 'lease');
    requireCondition(lease.subscription === subscription.id, 'FORBIDDEN', 'lease belongs to another subscription');
    this.expire(subscription, now);
    if (lease.status === 'cancelled') {
      return this.leaseMetadata(lease);
    }
    requireCondition(subscription.activeLease === lease.id, 'CONFLICT', 'lease is no longer active');
    this.cancelActive(subscription, now, 'ABANDONED');
    return this.leaseMetadata(lease);
  }

  leaseMetadata(lease) {
    const result = clone(lease);
    return result;
  }

  history(id) {
    const subscription = this.find(id);
    return Object.values(this.state.leases)
      .filter((lease) => lease.subscription === subscription.id)
      .map((lease) => this.leaseMetadata(lease));
  }

  backlog(id) {
    const subscription = this.find(id);
    if (!subscription.active) {
      return {
        id: subscription.id,
        cursor: subscription.cursor,
        activeLease: subscription.activeLease,
        sites: {},
        aggregations: 0,
        total: 0,
      };
    }
    const sites = this.effectiveSites(subscription);
    const counts = {};
    for (const site of sites) {
      let cursor = subscription.cursor;
      let total = 0;
      while (true) {
        const page = this.inbox.releasedAfter(cursor, [site], MAX_RECORDS_PER_LEASE);
        total += page.filter((publication) => publication.kind === 'record').length;
        if (page.length === 0) {
          break;
        }
        cursor = page.at(-1).releaseIndex;
      }
      counts[site] = total;
    }
    let aggregations = 0;
    let cursor = subscription.cursor;
    while (true) {
      const page = this.inbox.releasedAfter(cursor, sites, MAX_RECORDS_PER_LEASE);
      aggregations += page.filter((publication) => publication.kind === 'manifest').length;
      if (page.length === 0) {
        break;
      }
      cursor = page.at(-1).releaseIndex;
    }
    return {
      id: subscription.id,
      cursor: subscription.cursor,
      activeLease: subscription.activeLease,
      sites: counts,
      aggregations,
      total: Object.values(counts).reduce((sum, value) => sum + value, 0),
    };
  }
}
