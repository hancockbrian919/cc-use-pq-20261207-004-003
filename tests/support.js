import { generateKeyPairSync, sign } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { TelemetryLedger } from '../src/service.js';
import { PROTOCOL } from '../src/protocol/envelope.js';
import { jsonBytes } from '../src/protocol/canonical.js';
import { digest } from '../src/protocol/canonical.js';

export const NOW = 1_800_000_000_000;

export function keys() {
  const pair = generateKeyPairSync('ed25519');
  return {
    privateKey: pair.privateKey,
    publicKey: pair.publicKey.export({ format: 'der', type: 'spki' }).toString('base64'),
  };
}

export function rules(overrides = {}) {
  return {
    maxAgeMs: 10_000,
    maxFutureMs: 100,
    maxGap: 5,
    maxPending: 3,
    metrics: [
      { metric: 'temperature', unit: 'celsius', minimum: -30, maximum: 100 },
      { metric: 'pressure', unit: 'kpa', minimum: 0, maximum: 200 },
    ],
    ...overrides,
  };
}

export function envelope(device, sequence, options = {}) {
  const time = options.capturedAt ?? NOW - 1000 + sequence;
  const body = {
    protocol: PROTOCOL,
    device: device.id,
    site: device.site,
    keyId: device.keyId,
    sequence,
    capturedAt: time,
    readings: [{ time, metric: 'temperature', unit: 'celsius', value: 50 }],
    ...options,
  };
  return {
    body,
    signature: sign(null, jsonBytes(body), device.privateKey).toString('base64'),
  };
}

export function environment(t) {
  const directory = mkdtempSync(join(tmpdir(), 'telemetry-ledger-test-'));
  const path = join(directory, 'ledger.json');
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  let now = NOW;
  const clock = () => now;
  const ledger = new TelemetryLedger(path, { clock });
  return {
    path,
    ledger,
    advance: (milliseconds) => { now += milliseconds; },
    reopen: () => new TelemetryLedger(path, { clock }),
  };
}

export function addSite(ledger, id, policy = rules()) {
  return ledger.registerSite({ id, label: 'Site ' + id, rules: policy });
}

export function addDevice(ledger, site, id, overrides = {}) {
  const pair = keys();
  const device = {
    id,
    site,
    keyId: 'key-1',
    publicKey: pair.publicKey,
    validFrom: NOW - 60_000,
    validUntil: NOW + 60_000,
    ...overrides,
  };
  ledger.registerDevice(device);
  return { ...device, privateKey: pair.privateKey };
}

export function subscribe(ledger, id, sites) {
  return ledger.registerSubscription({ id, label: 'Client ' + id, sites });
}

export function gatewayKey() {
  return keys();
}

export function addGateway(ledger, site, id, devices, overrides = {}) {
  const pair = keys();
  const gateway = {
    id,
    site,
    keyId: 'gateway-key',
    publicKey: pair.publicKey,
    devices,
    validFrom: NOW - 60_000,
    validUntil: NOW + 60_000,
    ...overrides,
  };
  ledger.registerGateway(gateway);
  return { ...gateway, privateKey: pair.privateKey };
}

export function manifest(gateway, entries, options = {}) {
  const createdAt = options.createdAt ?? NOW;
  const devices = options.devices ?? [...new Set(entries.map((entry) => entry.device))];
  const body = {
    protocol: 'industrial-aggregation/v1',
    gateway: gateway.id,
    site: gateway.site,
    keyId: gateway.keyId,
    devices,
    entries: entries.map((entry) => ({
      device: entry.device,
      sequence: entry.sequence,
      digest: entry.digest ?? (entry.envelope ? digest(entry.envelope) : undefined),
    })),
    createdAt,
    ...options.body,
  };
  return { body, signature: sign(null, jsonBytes(body), gateway.privateKey).toString('base64') };
}

export function aggregated(envelopeValue, gateway) {
  return { ...envelopeValue, gateway: gateway.id };
}

export function lease(ledger, id, maximum = 100, ttlMs = 1000) {
  return ledger.lease({ id, maximum, ttlMs });
}

export function ack(ledger, id, delivery) {
  return ledger.ack({ id, leaseId: delivery.id, manifest: delivery.manifest });
}
