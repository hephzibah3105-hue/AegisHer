/**
 * AegisHer Storage Manager
 * Uses chrome.storage.local for lightweight metadata/settings.
 * Uses IndexedDB for heavy evidence records and screenshots.
 * Enforces retention (7/30/90 days), individual deletion, full vault wipe,
 * quota handling, and an optional Web Crypto API (AES-GCM) wrapper.
 * NEVER uses chrome.storage.sync.
 */

(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory();
  } else {
    root.StorageManager = factory();
  }
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  const DB_NAME = 'AegisHer_Evidence_DB';
  const DB_VERSION = 1;
  const STORE_NAME = 'evidence_records';

  let dbInstance = null;
  let activeCryptoKey = null;
  let encryptionEnabled = false;

  // --- IndexedDB Initialization ---
  function openDatabase() {
    if (dbInstance) return Promise.resolve(dbInstance);

    return new Promise((resolve, reject) => {
      // In Service Workers or Extension pages
      const idb = typeof indexedDB !== 'undefined' ? indexedDB : null;
      if (!idb) {
        return reject(new Error('IndexedDB is not available in current environment.'));
      }

      const req = idb.open(DB_NAME, DB_VERSION);

      req.onupgradeneeded = (e) => {
        const db = e.target.result;
        if (!db.objectStoreNames.contains(STORE_NAME)) {
          const store = db.createObjectStore(STORE_NAME, { keyPath: 'id' });
          store.createIndex('timestamp', 'timestamp', { unique: false });
          store.createIndex('threatScore', 'threatScore', { unique: false });
        }
      };

      req.onsuccess = (e) => {
        dbInstance = e.target.result;
        resolve(dbInstance);
      };

      req.onerror = (e) => {
        console.error('[AegisHer StorageManager] IndexedDB open error:', e.target.error);
        reject(e.target.error);
      };
    });
  }

  // --- Optional Web Crypto API (AES-GCM) Wrapper ---
  // No hardcoded keys. Default state is unencrypted local storage.
  function isEncryptionActive() {
    return encryptionEnabled && activeCryptoKey !== null;
  }

  async function enableEncryptionWithPassphrase(passphrase) {
    if (!passphrase || typeof passphrase !== 'string' || passphrase.length < 8) {
      throw new Error('Passphrase must be at least 8 characters long.');
    }

    const enc = new TextEncoder();
    const keyMaterial = await crypto.subtle.importKey(
      'raw',
      enc.encode(passphrase),
      { name: 'PBKDF2' },
      false,
      ['deriveKey']
    );

    // Fixed salt for local user derivation or stored salt in storage.local
    const salt = enc.encode('AegisHer_Local_Salt_Secured_2026');
    activeCryptoKey = await crypto.subtle.deriveKey(
      {
        name: 'PBKDF2',
        salt: salt,
        iterations: 100000,
        hash: 'SHA-256'
      },
      keyMaterial,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    );

    encryptionEnabled = true;
    return true;
  }

  function disableEncryption() {
    activeCryptoKey = null;
    encryptionEnabled = false;
  }

  async function encryptPayload(dataObj) {
    if (!isEncryptionActive()) {
      return { encrypted: false, data: dataObj };
    }

    const iv = crypto.getRandomValues(new Uint8Array(12));
    const jsonString = JSON.stringify(dataObj);
    const enc = new TextEncoder();
    const encodedData = enc.encode(jsonString);

    const ciphertext = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: iv },
      activeCryptoKey,
      encodedData
    );

    return {
      encrypted: true,
      iv: Array.from(iv),
      ciphertext: Array.from(new Uint8Array(ciphertext))
    };
  }

  async function decryptPayload(storedObj) {
    if (!storedObj || !storedObj.encrypted) {
      return storedObj ? storedObj.data : null;
    }

    if (!isEncryptionActive()) {
      throw new Error('Record is encrypted, but encryption key is not initialized.');
    }

    const iv = new Uint8Array(storedObj.iv);
    const ciphertext = new Uint8Array(storedObj.ciphertext);

    const decrypted = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: iv },
      activeCryptoKey,
      ciphertext
    );

    const dec = new TextDecoder();
    return JSON.parse(dec.decode(decrypted));
  }

  // --- Metadata Synchronization in chrome.storage.local ---
  function updateMetadataIndex(items) {
    if (typeof chrome === 'undefined' || !chrome.storage || !chrome.storage.local) {
      return Promise.resolve();
    }

    // Keep lightweight metadata in chrome.storage.local (exclude heavy screenshot data)
    const metaList = items.map(item => ({
      id: item.id,
      timestamp: item.timestamp,
      url: item.url,
      title: item.title,
      threatScore: item.threatScore,
      threatType: item.threatType || item.threatCategory,
      threatCategory: item.threatCategory || item.threatType,
      matches: item.matches || [],
      snippet: item.snippet || '',
      hasScreenshot: Boolean(item.screenshot),
      isHoneypot: Boolean(item.isHoneypot)
    })).slice(0, 100);

    return new Promise((resolve) => {
      chrome.storage.local.set({
        aegis_vault: metaList,
        aegis_evidence_vault: metaList,
        aegis_vault_count: items.length
      }, () => {
        resolve();
      });
    });
  }

  // --- Core CRUD Operations ---

  /**
   * Saves an evidence record.
   * Stores full record (including screenshot) into IndexedDB.
   * Updates lightweight metadata in chrome.storage.local.
   */
  async function saveEvidence(record) {
    if (!record || !record.id) {
      throw new Error('Evidence record must include a unique "id".');
    }

    const db = await openDatabase();

    const packaged = await encryptPayload(record);
    const dbRecord = {
      id: record.id,
      timestamp: record.timestamp || new Date().toISOString(),
      threatScore: record.threatScore,
      encrypted: packaged.encrypted,
      payload: packaged
    };

    return new Promise((resolve, reject) => {
      try {
        const tx = db.transaction([STORE_NAME], 'readwrite');
        const store = tx.objectStore(STORE_NAME);
        const req = store.put(dbRecord);

        req.onsuccess = async () => {
          try {
            // Also refresh local metadata index
            const allItems = await getAllEvidence();
            await updateMetadataIndex(allItems);
            resolve(record.id);
          } catch (e) {
            resolve(record.id);
          }
        };

        req.onerror = (e) => {
          const err = e.target.error;
          if (err && err.name === 'QuotaExceededError') {
            console.warn('[AegisHer StorageManager] IndexedDB Quota Exceeded. Attempting automatic 7-day pruning...');
            enforceRetention(7)
              .then(() => {
                // Retry saving once after pruning
                const retryTx = db.transaction([STORE_NAME], 'readwrite');
                retryTx.objectStore(STORE_NAME).put(dbRecord);
                retryTx.oncomplete = () => resolve(record.id);
                retryTx.onerror = (re) => reject(new Error('Quota exceeded even after pruning oldest items.'));
              })
              .catch(reject);
          } else {
            reject(err);
          }
        };
      } catch (err) {
        reject(err);
      }
    });
  }

  /**
   * Retrieves all evidence records, ordered newest first.
   */
  async function getAllEvidence() {
    const db = await openDatabase();

    return new Promise((resolve, reject) => {
      const tx = db.transaction([STORE_NAME], 'readonly');
      const store = tx.objectStore(STORE_NAME);
      const req = store.getAll();

      req.onsuccess = async (e) => {
        const rawRecords = e.target.result || [];
        const unpacked = [];

        for (const item of rawRecords) {
          try {
            if (item.payload) {
              const fullData = await decryptPayload(item.payload);
              unpacked.push(fullData);
            } else {
              unpacked.push(item);
            }
          } catch (decErr) {
            console.warn('[AegisHer StorageManager] Could not decrypt item:', item.id, decErr);
            unpacked.push({
              id: item.id,
              timestamp: item.timestamp,
              threatScore: item.threatScore,
              snippet: '[Encrypted Evidence Item — Key required to view]',
              url: 'Encrypted',
              title: 'Encrypted'
            });
          }
        }

        // Sort descending by timestamp
        unpacked.sort((a, b) => new Date(b.timestamp) - new Date(a.timestamp));
        resolve(unpacked);
      };

      req.onerror = (e) => reject(e.target.error);
    });
  }

  /**
   * Retrieves single evidence record by ID.
   */
  async function getEvidenceById(id) {
    if (!id) return null;
    const db = await openDatabase();

    return new Promise((resolve, reject) => {
      const tx = db.transaction([STORE_NAME], 'readonly');
      const store = tx.objectStore(STORE_NAME);
      const req = store.get(id);

      req.onsuccess = async (e) => {
        const item = e.target.result;
        if (!item) return resolve(null);

        try {
          if (item.payload) {
            const data = await decryptPayload(item.payload);
            resolve(data);
          } else {
            resolve(item);
          }
        } catch (err) {
          reject(err);
        }
      };

      req.onerror = (e) => reject(e.target.error);
    });
  }

  /**
   * Deletes an individual evidence record by ID.
   */
  async function deleteEvidence(id) {
    if (!id) return false;
    const db = await openDatabase();

    return new Promise((resolve, reject) => {
      const tx = db.transaction([STORE_NAME], 'readwrite');
      const store = tx.objectStore(STORE_NAME);
      const req = store.delete(id);

      req.onsuccess = async () => {
        try {
          const remaining = await getAllEvidence();
          await updateMetadataIndex(remaining);
          resolve(true);
        } catch (e) {
          resolve(true);
        }
      };

      req.onerror = (e) => reject(e.target.error);
    });
  }

  /**
   * Clears ALL evidence from IndexedDB and resets local metadata.
   */
  async function clearVault() {
    const db = await openDatabase();

    return new Promise((resolve, reject) => {
      const tx = db.transaction([STORE_NAME], 'readwrite');
      const store = tx.objectStore(STORE_NAME);
      const req = store.clear();

      req.onsuccess = async () => {
        if (typeof chrome !== 'undefined' && chrome.storage && chrome.storage.local) {
          chrome.storage.local.set({
            aegis_vault: [],
            aegis_evidence_vault: [],
            aegis_vault_count: 0
          }, () => {
            resolve(true);
          });
        } else {
          resolve(true);
        }
      };

      req.onerror = (e) => reject(e.target.error);
    });
  }

  /**
   * Enforces retention policy (7, 30, or 90 days).
   * Deletes records whose timestamp is older than retention period.
   */
  async function enforceRetention(retentionDays = 30) {
    const days = parseInt(retentionDays, 10);
    if (isNaN(days) || days <= 0) return 0;

    const cutoffDate = new Date(Date.now() - days * 24 * 60 * 60 * 1000);
    const db = await openDatabase();

    return new Promise((resolve, reject) => {
      const tx = db.transaction([STORE_NAME], 'readwrite');
      const store = tx.objectStore(STORE_NAME);
      const req = store.getAll();

      req.onsuccess = async (e) => {
        const records = e.target.result || [];
        let deletedCount = 0;

        for (const r of records) {
          const itemDate = new Date(r.timestamp);
          if (itemDate < cutoffDate) {
            store.delete(r.id);
            deletedCount++;
          }
        }

        tx.oncomplete = async () => {
          try {
            const remaining = await getAllEvidence();
            await updateMetadataIndex(remaining);
          } catch (e) {}
          console.log(`[AegisHer StorageManager] Enforced retention (${days} days): removed ${deletedCount} records.`);
          resolve(deletedCount);
        };
      };

      req.onerror = (e) => reject(e.target.error);
    });
  }

  /**
   * Inspects storage usage details.
   */
  async function getStorageStats() {
    let quota = 0;
    let usage = 0;

    if (typeof navigator !== 'undefined' && navigator.storage && navigator.storage.estimate) {
      try {
        const est = await navigator.storage.estimate();
        quota = est.quota || 0;
        usage = est.usage || 0;
      } catch (e) {}
    }

    const items = await getAllEvidence().catch(() => []);

    return {
      totalItems: items.length,
      usageBytes: usage,
      quotaBytes: quota,
      usageMB: (usage / (1024 * 1024)).toFixed(2),
      quotaMB: (quota / (1024 * 1024)).toFixed(2),
      isEncryptionActive: isEncryptionActive()
    };
  }

  return {
    openDatabase,
    saveEvidence,
    getAllEvidence,
    getEvidenceById,
    deleteEvidence,
    clearVault,
    enforceRetention,
    getStorageStats,
    isEncryptionActive,
    enableEncryptionWithPassphrase,
    disableEncryption
  };
});
