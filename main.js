'use strict';

const crypto = require('node:crypto');

// Headless-compatible base Plugin shim when running outside Electron Obsidian runtime (e.g. node --test)
let BasePluginClass = class {
  constructor(app, manifest) {
    this.app = app;
    this.manifest = manifest;
  }
  addCommand() {}
  addSettingTab() {}
};
try {
  // eslint-disable-next-line global-require, import/no-unresolved
  const obsidian = require('obsidian');
  if (obsidian && obsidian.Plugin) {
    BasePluginClass = obsidian.Plugin;
  }
} catch (_err) {
  // Running in Node.js verification harness
}

function parseMarkdownFrontmatter(markdownText) {
  const match = /^---\r?\n([\s\S]*?)\r?\n---/.exec(String(markdownText || ''));
  if (!match) return { hasFrontmatter: false, attributes: {} };
  const attrs = {};
  for (const line of match[1].split(/\r?\n/)) {
    const idx = line.indexOf(':');
    if (idx > 0) {
      const k = line.slice(0, idx).trim();
      const v = line.slice(idx + 1).trim().replace(/^["']|["']$/g, '');
      attrs[k] = v;
    }
  }
  return { hasFrontmatter: true, attributes: attrs };
}

function auditVaultMarkdownFiles(files, requiredKeys = ['control_id', 'owner', 'review_date']) {
  const sorted = [...files].sort((a, b) => String(a.path).localeCompare(String(b.path)));
  let prevHash = '0'.repeat(64);
  const ledger = [];
  const violations = [];

  for (const file of sorted) {
    const parsed = parseMarkdownFrontmatter(file.content);
    const missingKeys = requiredKeys.filter((k) => !parsed.attributes[k]);
    if (!parsed.hasFrontmatter || missingKeys.length > 0) {
      violations.push({
        path: file.path,
        missingKeys: parsed.hasFrontmatter ? missingKeys : requiredKeys,
      });
    }

    const contentHash = crypto.createHash('sha256').update(String(file.content), 'utf8').digest('hex');
    const chainHash = crypto
      .createHash('sha256')
      .update(`${prevHash}:${file.path}:${contentHash}`, 'utf8')
      .digest('hex');

    ledger.push({
      path: file.path,
      controlId: parsed.attributes.control_id || null,
      contentSha256: contentHash,
      chainSha256: chainHash,
    });
    prevHash = chainHash;
  }

  return {
    scannedCount: sorted.length,
    compliantCount: sorted.length - violations.length,
    violationCount: violations.length,
    violations,
    vaultRootChainSha256: prevHash,
    ledger,
  };
}

function verifyObsidianPolarLicense(licenseKey, hmacSecret = 'rbviv-obsidian-polar-v2') {
  if (!licenseKey || !String(licenseKey).startsWith('RBVIV-PRO-')) {
    return { active: false, tier: 'community_free' };
  }
  const parts = String(licenseKey).split('-');
  if (parts.length !== 4) {
    return { active: false, tier: 'community_free' };
  }
  const customerId = parts[2];
  const providedMac = parts[3];
  const expectedMac = crypto
    .createHmac('sha256', hmacSecret)
    .update(`RBVIV-PRO-${customerId}`, 'utf8')
    .digest('hex')
    .slice(0, 16)
    .toUpperCase();

  const a = Buffer.from(providedMac, 'utf8');
  const b = Buffer.from(expectedMac, 'utf8');
  const valid = a.length === b.length && crypto.timingSafeEqual(a, b);
  return {
    active: valid,
    tier: valid ? 'pro_audit_exporter' : 'community_free',
    customerId: valid ? customerId : null,
  };
}

class RbvivComplianceAuditVaultPlugin extends BasePluginClass {
  async onload() {
    this.addCommand({
      id: 'rbviv-seal-compliance-vault',
      name: 'Seal & Export SOC2/ISO-27001 Hash-Chained Evidence Ledger',
      callback: async () => this.runHeadlessAudit([]),
    });
  }

  runHeadlessAudit(files) {
    return auditVaultMarkdownFiles(files);
  }
}

module.exports = RbvivComplianceAuditVaultPlugin;
module.exports.parseMarkdownFrontmatter = parseMarkdownFrontmatter;
module.exports.auditVaultMarkdownFiles = auditVaultMarkdownFiles;
module.exports.verifyObsidianPolarLicense = verifyObsidianPolarLicense;
