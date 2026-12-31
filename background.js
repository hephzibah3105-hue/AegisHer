// AegisHer Background Service Worker (Manifest V3)
// 100% Offline-First Architecture & Privacy Shield

importScripts(
  'privacy/privacy-settings.js',
  'privacy/data-sanitizer.js',
  'privacy/storage-manager.js',
  'privacy/local-analyzer.js',
  'privacy/privacy-engine.js'
);

console.log('[AegisHer] Service Worker active with Privacy Engine.');

// Initialize privacy engine & retention policies
chrome.runtime.onInstalled.addListener(async () => {
  console.log('[AegisHer] Extension installed. Initializing local storage and privacy engine.');
  try {
    await self.PrivacyEngine.init();
    const settings = await self.PrivacySettings.getSettings();
    await self.StorageManager.enforceRetention(settings.retentionDays || 30);
  } catch (err) {
    console.error('[AegisHer] Initialization error:', err);
  }
});

// Allowlist of permitted message actions
const ALLOWED_ACTIONS = new Set([
  'UPDATE_LIVE_PAGE_STATS',
  'ANALYZE_LINK',
  'THREAT_DETECTED',
  'GET_EVIDENCE_VAULT',
  'GET_FULL_EVIDENCE_BY_ID',
  'CLEAR_VAULT',
  'DELETE_EVIDENCE',
  'HONEYPOT_TRIGGERED',
  'MANUAL_VAULT_CAPTURE',
  'GET_PRIVACY_STATUS',
  'UPDATE_PRIVACY_SETTINGS',
  'GET_PRIVACY_SETTINGS',
  'ENFORCE_RETENTION'
]);

// Helper for payload string length validation
function validateStringField(val, maxLength = 2048) {
  if (val === undefined || val === null) return true;
  return typeof val === 'string' && val.length <= maxLength;
}

// Hardened message router
chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
  // 1. Validate sender identity (must originate from this extension instance)
  if (!sender || sender.id !== chrome.runtime.id) {
    console.warn('[AegisHer Security] Rejected message from unverified sender:', sender);
    sendResponse({ success: false, error: 'Unauthorized sender identity' });
    return false;
  }

  // 2. Validate action against strict allowlist
  if (!request || typeof request !== 'object' || !ALLOWED_ACTIONS.has(request.action)) {
    console.warn('[AegisHer Security] Rejected unlisted action:', request ? request.action : 'null');
    sendResponse({ success: false, error: 'Invalid or disallowed action' });
    return false;
  }

  // 3. Payload validation
  if (request.url && !validateStringField(request.url, 2048)) {
    sendResponse({ success: false, error: 'URL exceeds maximum length (2048 chars)' });
    return false;
  }
  if (request.snippet && !validateStringField(request.snippet, 10000)) {
    sendResponse({ success: false, error: 'Snippet exceeds maximum length (10000 chars)' });
    return false;
  }
  if (request.title && !validateStringField(request.title, 500)) {
    sendResponse({ success: false, error: 'Title exceeds maximum length (500 chars)' });
    return false;
  }

  // Action: Live page statistics
  if (request.action === 'UPDATE_LIVE_PAGE_STATS') {
    const tabId = sender.tab ? sender.tab.id : 'global';
    chrome.storage.local.set({ [`tab_stats_${tabId}`]: request.stats });
    sendResponse({ success: true });
    return false;
  }

  // Action: URL Analysis (100% Local Heuristics)
  if (request.action === 'ANALYZE_LINK') {
    chrome.storage.local.get({ aegis_shield_active: true }, (res) => {
      if (res.aegis_shield_active === false) {
        sendResponse({ score: 0, riskLevel: 'PAUSED', factors: ['Shield protection is paused'] });
        return;
      }
      self.PrivacyEngine.analyzeUrl(request.url)
        .then(result => sendResponse(result))
        .catch(err => {
          console.warn('[AegisHer] URL analysis fallback:', err);
          const fallback = self.LocalAnalyzer.calculateUrlRiskScore(request.url);
          sendResponse(fallback);
        });
    });
    return true; // Keep channel open for async response
  }

  // Action: High-Severity Threat Detected
  if (request.action === 'THREAT_DETECTED') {
    const { score, threatType, matches, snippet, url, title } = request;

    if (score < 80) {
      sendResponse({ success: false, reason: 'Threat score below 80 threshold' });
      return false;
    }

    chrome.storage.local.get({ aegis_shield_active: true }, (shieldRes) => {
      if (shieldRes.aegis_shield_active === false) {
        sendResponse({ success: false, reason: 'Shield protection is paused' });
        return;
      }

      const targetWindowId = (sender.tab && sender.tab.windowId) ? sender.tab.windowId : null;
      const targetUrl = (sender.tab && sender.tab.url) ? sender.tab.url : (url || 'Unknown URL');
      const targetTitle = (sender.tab && sender.tab.title) ? sender.tab.title : (title || 'Page Capture');

      chrome.tabs.captureVisibleTab(targetWindowId, { format: 'jpeg', quality: 60 }, async (dataUrl) => {
        const lastError = chrome.runtime.lastError;
        const screenshotData = lastError ? null : dataUrl;

        try {
          const result = await self.PrivacyEngine.handleThreatEvidence({
            timestamp: new Date().toISOString(),
            url: targetUrl,
            title: targetTitle,
            threatScore: score,
            threatType: threatType || 'HIGH_RISK_THREAT',
            threatCategory: threatType || 'HIGH_RISK_THREAT',
            matches: Array.isArray(matches) ? matches : [],
            snippet: snippet || '',
            isHoneypot: Boolean(request.isHoneypot)
          }, screenshotData);

          // Broadcast realtime alert to extension views
          chrome.runtime.sendMessage({
            action: 'REALTIME_ALERT',
            threat: result.evidence
          }).catch(() => {});

          sendResponse({ success: true, saved: result.saved, evidenceId: result.evidenceId });
        } catch (err) {
          console.error('[AegisHer] Failed to store threat evidence:', err);
          sendResponse({ success: false, error: err.message });
        }
      });
    });

    return true; // Async channel
  }

  // Action: Manual Evidence Capture from Active Tab
  if (request.action === 'MANUAL_VAULT_CAPTURE') {
    chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
      const activeTab = tabs && tabs[0];
      const targetWindowId = activeTab ? activeTab.windowId : null;
      const targetUrl = activeTab ? activeTab.url : (request.url || 'Active Tab');
      const targetTitle = activeTab ? activeTab.title : (request.title || 'Manual Evidence Capture');

      chrome.tabs.captureVisibleTab(targetWindowId, { format: 'jpeg', quality: 60 }, async (dataUrl) => {
        const lastError = chrome.runtime.lastError;
        const screenshotData = lastError ? null : dataUrl;

        try {
          const result = await self.PrivacyEngine.handleThreatEvidence({
            timestamp: new Date().toISOString(),
            url: targetUrl,
            title: targetTitle,
            threatScore: 'N/A',
            threatType: 'USER_MANUAL_REPORT',
            threatCategory: 'USER_MANUAL_REPORT',
            matches: ['USER_MANUAL_REPORT'],
            snippet: 'Manually vaulted by user via AegisHer Shield overlay.',
            isHoneypot: false
          }, screenshotData);

          chrome.runtime.sendMessage({
            action: 'REALTIME_ALERT',
            threat: result.evidence
          }).catch(() => {});

          sendResponse({ success: true, evidenceId: result.evidenceId });
        } catch (err) {
          console.error('[AegisHer] Manual capture error:', err);
          sendResponse({ success: false, error: err.message });
        }
      });
    });

    return true; // Async channel
  }

  // Action: Retrieve Vaulted Evidence List
  if (request.action === 'GET_EVIDENCE_VAULT') {
    self.StorageManager.getAllEvidence()
      .then(items => sendResponse({ vault: items }))
      .catch(err => {
        // Fallback to chrome.storage.local metadata
        chrome.storage.local.get({ aegis_vault: [], aegis_evidence_vault: [] }, (res) => {
          sendResponse({ vault: res.aegis_vault || res.aegis_evidence_vault || [] });
        });
      });
    return true;
  }

  // Action: Retrieve Full Evidence Record by ID (including full screenshot)
  if (request.action === 'GET_FULL_EVIDENCE_BY_ID') {
    self.StorageManager.getEvidenceById(request.id)
      .then(item => sendResponse({ success: true, item: item }))
      .catch(err => sendResponse({ success: false, error: err.message }));
    return true;
  }

  // Action: Delete Single Evidence Item
  if (request.action === 'DELETE_EVIDENCE') {
    self.StorageManager.deleteEvidence(request.id)
      .then(() => sendResponse({ success: true }))
      .catch(err => sendResponse({ success: false, error: err.message }));
    return true;
  }

  // Action: Clear Vault Completely
  if (request.action === 'CLEAR_VAULT') {
    self.StorageManager.clearVault()
      .then(() => {
        console.log('[AegisHer] Evidence vault wiped locally.');
        chrome.runtime.sendMessage({ action: 'REALTIME_ALERT' }).catch(() => {});
        sendResponse({ success: true });
      })
      .catch(err => sendResponse({ success: false, error: err.message }));
    return true;
  }

  // Action: Honeypot Triggered Event
  if (request.action === 'HONEYPOT_TRIGGERED') {
    chrome.storage.local.get({ aegis_shield_active: true, aegis_honeypot_stats: { totalBaited: 0, decoyInput: 0, apiHook: 0, decoyLink: 0 } }, (res) => {
      if (res.aegis_shield_active === false) {
        sendResponse({ success: false, logged: false, reason: 'Shield protection is paused' });
        return;
      }
      const hpStats = res.aegis_honeypot_stats || { totalBaited: 0, decoyInput: 0, apiHook: 0, decoyLink: 0 };
      hpStats.totalBaited += 1;
      chrome.storage.local.set({ aegis_honeypot_stats: hpStats }, () => {
        sendResponse({ success: true, logged: true });
      });
    });
    return true;
  }

  // Action: Query Live Privacy Status
  if (request.action === 'GET_PRIVACY_STATUS') {
    const status = self.PrivacyEngine.getStatus();
    self.PrivacySettings.getSettings().then(settings => {
      sendResponse({ status: { ...status, settings } });
    });
    return true;
  }

  // Action: Query / Update Privacy Settings
  if (request.action === 'GET_PRIVACY_SETTINGS') {
    self.PrivacySettings.getSettings().then(settings => sendResponse({ settings }));
    return true;
  }

  if (request.action === 'UPDATE_PRIVACY_SETTINGS') {
    self.PrivacySettings.updateSettings(request.settings || {})
      .then(updated => {
        if (request.settings && request.settings.retentionDays) {
          self.StorageManager.enforceRetention(request.settings.retentionDays);
        }
        sendResponse({ success: true, settings: updated });
      })
      .catch(err => sendResponse({ success: false, error: err.message }));
    return true;
  }

  if (request.action === 'ENFORCE_RETENTION') {
    const days = request.days || 30;
    self.StorageManager.enforceRetention(days)
      .then(count => sendResponse({ success: true, deletedCount: count }))
      .catch(err => sendResponse({ success: false, error: err.message }));
    return true;
  }
});
