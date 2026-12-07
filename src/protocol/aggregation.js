import { canonical, digest } from './canonical.js';
import {
  requireCondition, fields, identifier, integer, list, timestamp, digestString, clone,
} from './validation.js';
import { validateEnvelope, validateSignature } from './envelope.js';

export const AGGREGATION_PROTOCOL = 'industrial-aggregation/v1';
const MAX_AGGREGATION_BYTES = 512 * 1024;
const MAX_ENTRIES = 500;

function deviceScope(value) {
  list(value, 'devices', 1, MAX_ENTRIES);
  const devices = value.map((item) => identifier(item, 'device'));
  requireCondition(new Set(devices).size === devices.length, 'INVALID_INPUT', 'devices contains duplicates');
  return devices;
}

export function validateManifestBody(body) {
  fields(body, ['protocol', 'gateway', 'site', 'keyId', 'devices', 'entries', 'createdAt'], [], 'manifest body');
  requireCondition(body.protocol === AGGREGATION_PROTOCOL, 'INVALID_INPUT', 'unsupported aggregation protocol');
  identifier(body.gateway, 'gateway');
  identifier(body.site, 'site');
  identifier(body.keyId, 'keyId');
  const devices = deviceScope(body.devices);
  timestamp(body.createdAt, 'createdAt');

  list(body.entries, 'entries', 1, MAX_ENTRIES);
  const keys = new Set();
  for (const [index, entry] of body.entries.entries()) {
    const name = 'manifest entry ' + index;
    fields(entry, ['device', 'sequence', 'digest'], [], name);
    identifier(entry.device, name + '.device');
    integer(entry.sequence, name + '.sequence', 1);
    digestString(entry.digest, name + '.digest');
    requireCondition(devices.includes(entry.device),
      'INVALID_INPUT', name + '.device is outside the declared device scope');
    requireCondition(!keys.has(entry.device + '#' + entry.sequence),
      'INVALID_INPUT', 'manifest lists a device sequence twice');
    keys.add(entry.device + '#' + entry.sequence);
  }
  return body;
}

export function validateManifest(manifest) {
  fields(manifest, ['body', 'signature'], [], 'aggregation manifest');
  validateManifestBody(manifest.body);
  validateSignature(manifest.signature);
  requireCondition(Buffer.byteLength(canonical(manifest)) <= MAX_AGGREGATION_BYTES,
    'INVALID_INPUT', 'manifest exceeds size limit');
  return manifest;
}

export function manifestDigest(manifest) {
  validateManifest(manifest);
  return digest(manifest);
}

export function summarizeManifest(manifest) {
  const { body } = manifest;
  return {
    gateway: body.gateway,
    site: body.site,
    devices: clone(body.devices),
    entries: body.entries.map((entry) => ({
      device: entry.device,
      sequence: entry.sequence,
      digest: entry.digest,
    })),
    createdAt: body.createdAt,
    digest: manifestDigest(manifest),
  };
}

export function validateAggregatedEnvelope(envelope, gateway) {
  fields(envelope, ['body', 'signature', 'gateway'], [], 'aggregated envelope');
  identifier(envelope.gateway, 'gateway');
  requireCondition(envelope.gateway === gateway, 'INVALID_INPUT', 'envelope names a different gateway');
  validateEnvelope({ body: envelope.body, signature: envelope.signature });
  return envelope;
}
