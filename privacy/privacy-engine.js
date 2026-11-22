/**
 * AegisHer Privacy Engine
 * Central coordinator for offline analysis, data sanitization, storage retention,
 * and live runtime status tracking.
 */

(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory();
  } else {
    root.PrivacyEngine = factory();
  }
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  // Dependencies can be in scope (via importScripts or script tags) or on root
  function getModule(name) {
    if (typeof self !== 'undefined' && self[name]) return self[name];
    if (typeof window !== 'undefined' && window[name]) return window[name];
    if (typeof globalThis !== 'undefined' && globalThis[name]) return globalThis[name];
    return null;
  }

  const state = {
    localActive: true,
    modelLoaded: false,
    storageActive: false,
    externalIntelActive: false,
    lastAnalysisTimestamp: null
  };

  let initialized = false;

  async function init() {
    if (initialized) return getStatus();

    const Settings = getModule('PrivacySettings');
    const Storage = getModule('StorageManager');
    const Analyzer = getModule('LocalAnalyzer');

    // 1. Load initial settings
    if (Settings) {
      const settings = await Settings.getSettings();
      state.localActive = settings.localActive !== false;
      state.externalIntelActive = settings.externalIntelActive === true;

      // Listen for dynamic changes
      Settings.onSettingsChanged((newSettings) => {
        state.localActive = newSettings.localActive !== false;
        state.externalIntelActive = newSettings.externalIntelActive === true;
      });
    }

    // 2. Initialize Storage & check DB availability
    if (Storage) {
      try {
        await Storage.openDatabase();
        state.storageActive = true;

        // Enforce retention policy on initialization
        if (Settings) {
          const s = await Settings.getSettings();
          await Storage.enforceRetention(s.retentionDays || 30);
        }
      } catch (e) {
        console.warn('[AegisHer PrivacyEngine] Storage initialization warning:', e);
        state.storageActive = false;
      }
    }

    // 3. Pre-load local threat model
    if (Analyzer) {
      try {
        await Analyzer.loadThreatModel();
        state.modelLoaded = Analyzer.isModelLoaded();
      } catch (err) {
        console.error('[AegisHer PrivacyEngine] Model load error:', err);
        state.modelLoaded = false;
      }
    }

    initialized = true;
    return getStatus();
  }

  function getStatus() {
    const Analyzer = getModule('LocalAnalyzer');
    if (Analyzer) {
      state.modelLoaded = Analyzer.isModelLoaded();
    }
    return { ...state };
  }

  /**
   * Evaluates a URL locally. Gated by localActive setting.
   */
  async function analyzeUrl(urlString) {
    const Settings = getModule('PrivacySettings');
    const Analyzer = getModule('LocalAnalyzer');

    if (Settings) {
      const settings = await Settings.getSettings();
      if (!settings.localActive) {
        return { score: 0, riskLevel: 'BYPASSED', factors: ['Local AI processing is turned OFF in Privacy Settings'] };
      }
    }

    if (!Analyzer) {
      throw new Error('[AegisHer PrivacyEngine] LocalAnalyzer module unavailable.');
    }

    state.lastAnalysisTimestamp = new Date().toISOString();
    return Analyzer.calculateUrlRiskScore(urlString);
  }

  /**
   * Evaluates text locally. Gated by localActive setting.
   */
  async function analyzeText(text) {
    const Settings = getModule('PrivacySettings');
    const Analyzer = getModule('LocalAnalyzer');

    if (Settings) {
      const settings = await Settings.getSettings();
      if (!settings.localActive) {
        return { score: 0, category: 'SAFE', matches: [], snippet: '', details: 'Local AI disabled' };
      }
    }

    if (!Analyzer) {
      throw new Error('[AegisHer PrivacyEngine] LocalAnalyzer module unavailable.');
    }

    if (!Analyzer.isModelLoaded()) {
      await Analyzer.loadThreatModel();
      state.modelLoaded = Analyzer.isModelLoaded();
    }

    state.lastAnalysisTimestamp = new Date().toISOString();
    return Analyzer.analyzeTextLocally(text);
  }

  /**
   * Handles threat persistence with data sanitization and autoSaveEvidence gating.
   */
  async function handleThreatEvidence(rawPayload, screenshotDataUrl) {
    const Settings = getModule('PrivacySettings');
    const Sanitizer = getModule('DataSanitizer');
    const Storage = getModule('StorageManager');

    const settings = Settings ? await Settings.getSettings() : { autoSaveEvidence: true };

    // Sanitize metadata to remove credentials, long page dumps, OTPs
    const sanitized = Sanitizer ? Sanitizer.sanitizeMetadata(rawPayload) : rawPayload;

    const evidenceRecord = {
      id: rawPayload.id || ('ev_' + Date.now() + '_' + Math.random().toString(36).substring(2, 7)),
      timestamp: sanitized.timestamp || new Date().toISOString(),
      url: sanitized.url || 'Unknown URL',
      title: sanitized.title || 'Threat Detected',
      threatScore: sanitized.threatScore || sanitized.score || 85,
      threatType: sanitized.threatType || sanitized.threatCategory || 'HIGH_RISK_THREAT',
      threatCategory: sanitized.threatCategory || sanitized.threatType || 'HIGH_RISK_THREAT',
      matches: sanitized.matches || [],
      snippet: sanitized.snippet || '',
      screenshot: screenshotDataUrl || null,
      isHoneypot: Boolean(rawPayload.isHoneypot)
    };

    // If autoSaveEvidence is OFF, we do not store in database
    if (!settings.autoSaveEvidence) {
      console.log('[AegisHer PrivacyEngine] Auto-Save Evidence is OFF. Incident was not vaulted.');
      return { saved: false, reason: 'AUTO_SAVE_DISABLED', evidence: evidenceRecord };
    }

    if (!Storage) {
      throw new Error('[AegisHer PrivacyEngine] StorageManager module unavailable.');
    }

    await Storage.saveEvidence(evidenceRecord);
    return { saved: true, evidenceId: evidenceRecord.id, evidence: evidenceRecord };
  }

  return {
    init,
    getStatus,
    analyzeUrl,
    analyzeText,
    handleThreatEvidence
  };
});
