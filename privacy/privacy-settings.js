/**
 * AegisHer Privacy Settings
 * Manages privacy preferences persisted strictly in chrome.storage.local.
 * Toggles actively gate execution across all extension components.
 */

(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory();
  } else {
    root.PrivacySettings = factory();
  }
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  const STORAGE_KEY = 'aegis_privacy_settings';

  const DEFAULT_SETTINGS = {
    localActive: true,          // Local AI Processing [ON by default]
    autoSaveEvidence: true,     // Auto-Save Evidence [ON by default]
    externalIntelActive: false, // External Threat Intel [OFF by default for privacy]
    retentionDays: 30,          // Retention period: 7, 30, or 90 days
    redactPiiOnExport: true,    // Redact PII on Export [ON by default]
    encryptionActive: false     // Optional AES-GCM encryption [OFF by default]
  };

  /**
   * Retrieves current privacy settings.
   */
  async function getSettings() {
    return new Promise((resolve) => {
      if (typeof chrome === 'undefined' || !chrome.storage || !chrome.storage.local) {
        return resolve({ ...DEFAULT_SETTINGS });
      }

      chrome.storage.local.get([STORAGE_KEY], (res) => {
        const stored = res[STORAGE_KEY] || {};
        resolve({
          ...DEFAULT_SETTINGS,
          ...stored
        });
      });
    });
  }

  /**
   * Updates partial privacy settings.
   */
  async function updateSettings(partial) {
    const current = await getSettings();
    const updated = {
      ...current,
      ...partial
    };

    // Validate retentionDays
    if (updated.retentionDays !== 7 && updated.retentionDays !== 30 && updated.retentionDays !== 90) {
      updated.retentionDays = 30;
    }

    return new Promise((resolve) => {
      if (typeof chrome === 'undefined' || !chrome.storage || !chrome.storage.local) {
        return resolve(updated);
      }

      chrome.storage.local.set({ [STORAGE_KEY]: updated }, () => {
        // Broadcast change event
        if (typeof chrome.runtime !== 'undefined' && chrome.runtime.sendMessage) {
          chrome.runtime.sendMessage({
            action: 'PRIVACY_SETTINGS_CHANGED',
            settings: updated
          }).catch(() => {});
        }
        resolve(updated);
      });
    });
  }

  /**
   * Registers a listener for privacy settings changes.
   */
  function onSettingsChanged(callback) {
    if (typeof chrome === 'undefined' || !chrome.storage || !chrome.storage.onChanged) {
      return () => {};
    }

    const listener = (changes, area) => {
      if (area === 'local' && changes[STORAGE_KEY]) {
        callback(changes[STORAGE_KEY].newValue || DEFAULT_SETTINGS);
      }
    };

    chrome.storage.onChanged.addListener(listener);
    return () => chrome.storage.onChanged.removeListener(listener);
  }

  return {
    DEFAULT_SETTINGS,
    getSettings,
    updateSettings,
    onSettingsChanged
  };
});
