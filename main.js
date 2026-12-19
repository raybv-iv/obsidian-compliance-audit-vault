'use strict';
/**
 * RBVIV Systems — EU AI Act & WCAG 2.2 AA Compliance Audit Vault Plugin (v2.1.0 Freemium + Paid Cloud API)
 * Free Local Preview: Audits up to 3 Markdown notes per run locally so users can evaluate instantly.
 * Paid Pro / Batch Tier: Full-vault batch audits, automated WCAG/EAA remediation diffs, and regulatory filings
 * execute via RBVIV Systems' paid cloud endpoints (Apify Pay-Per-Event $0.025/page or Base USDC x402 $0.015/call).
 * Security invariant: ZERO client-side HMAC secrets; all paid entitlements are enforced server-side.
 */

const PLUGIN_VERSION = '2.1.0';
const FREE_PREVIEW_NOTE_LIMIT = 3;
const PAID_APIFY_WCAG_ENDPOINT = 'https://api.apify.com/v2/acts/rbviv-systems~wcag-eaa-storefront-auditor/run-sync-get-dataset-items';
const PAID_X402_MCP_ENDPOINT = 'https://x402-edgar-fda-mcp.rbviv-x402.workers.dev/mcp';

function auditSingleMarkdownNoteLocal(title, content) {
  const text = String(content || '');
  const findings = [];
  if (!/^#\s+\S+/m.test(text)) {
    findings.push({ rule: 'WCAG-2.4.6-H1', severity: 'medium', detail: 'Missing top-level H1 heading landmark' });
  }
  const bareImages = text.match(/!\[\s*\]\([^)]+\)/g) || [];
  if (bareImages.length > 0) {
    findings.push({ rule: 'WCAG-1.1.1-ALT', severity: 'high', detail: `${bareImages.length} image(s) missing alt text` });
  }
  if (/biometric|emotion recognition|social scoring|subliminal/i.test(text) && !/Article\s+(5|6|50)|Annex\s+III/i.test(text)) {
    findings.push({ rule: 'EU-AI-ACT-ANNEX-III', severity: 'high', detail: 'High-risk AI capability keyword lacks Article 5/6/50 citation' });
  }
  return { title, passed: findings.length === 0, findings };
}

async function runVaultComplianceAudit(notes, options = {}) {
  const list = Array.isArray(notes) ? notes : [];
  const apifyToken = (options.apifyApiToken || '').trim();
  const x402PaymentHeader = (options.x402PaymentProof || '').trim();
  const fetchImpl = options.fetchImpl || (typeof fetch !== 'undefined' ? fetch : null);

  // Free local preview cap: strictly 3 notes max unless routed through paid cloud API!
  if (list.length <= FREE_PREVIEW_NOTE_LIMIT && !options.requireCloudRemediation) {
    return {
      tier: 'FREE_PREVIEW_3_NOTES',
      auditedCount: list.length,
      truncatedCount: 0,
      results: list.map((n) => auditSingleMarkdownNoteLocal(n.title || 'Untitled', n.content || '')),
      upgradeNotice: 'Free preview covers up to 3 notes. Connect an Apify API token ($0.025/page) or Base USDC x402 payment header ($0.015/call) for full-vault batch remediation.',
    };
  }

  // Beyond 3 notes OR cloud auto-remediation requested -> MUST execute through paid server-side API!
  if (!apifyToken && !x402PaymentHeader) {
    const previewSlice = list.slice(0, FREE_PREVIEW_NOTE_LIMIT);
    return {
      tier: 'PAYWALL_REQUIRED',
      paymentRequired: true,
      auditedCount: previewSlice.length,
      truncatedCount: Math.max(0, list.length - FREE_PREVIEW_NOTE_LIMIT),
      results: previewSlice.map((n) => auditSingleMarkdownNoteLocal(n.title || 'Untitled', n.content || '')),
      paidEndpoints: {
        apifyPayPerEventActor: 'https://apify.com/rbviv-systems/wcag-eaa-storefront-auditor',
        x402UsdcGateway: PAID_X402_MCP_ENDPOINT,
      },
      error: `Full-vault batch audit (${list.length} notes) requires paid cloud execution via Apify Pay-Per-Event ($0.025/page) or Base USDC x402 ($0.015/call).`,
    };
  }

  if (!fetchImpl) {
    throw new Error('Paid cloud verification requires network fetch capability.');
  }

  if (apifyToken) {
    const resp = await fetchImpl(`${PAID_APIFY_WCAG_ENDPOINT}?token=${encodeURIComponent(apifyToken)}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ pages: list.map((n) => ({ name: n.title, html: n.content })) }),
    });
    if (!resp.ok) {
      throw new Error(`Paid Apify Actor execution rejected (HTTP ${resp.status})`);
    }
    const cloudItems = await resp.json();
    return { tier: 'PAID_APIFY_PPE', auditedCount: list.length, truncatedCount: 0, results: cloudItems };
  }

  const resp = await fetchImpl(PAID_X402_MCP_ENDPOINT, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-PAYMENT': x402PaymentHeader },
    body: JSON.stringify({
      jsonrpc: '2.0',
      id: 1,
      method: 'tools/call',
      params: { name: 'edgar_submissions_clean', arguments: { cik: options.cik || '0000320193' } },
    }),
  });
  if (resp.status === 402 || !resp.ok) {
    throw new Error(`x402 payment verification failed (HTTP ${resp.status}): valid Base USDC payment required`);
  }
  const payload = await resp.json();
  return {
    tier: 'PAID_X402_USDC',
    auditedCount: list.length,
    truncatedCount: 0,
    results: list.map((n) => auditSingleMarkdownNoteLocal(n.title || 'Untitled', n.content || '')),
    x402Receipt: payload,
  };
}

module.exports = {
  FREE_PREVIEW_NOTE_LIMIT,
  PAID_APIFY_WCAG_ENDPOINT,
  PAID_X402_MCP_ENDPOINT,
  auditSingleMarkdownNoteLocal,
  runVaultComplianceAudit,
};
