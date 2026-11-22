// AegisHer Content Script (Core Protection Suite)
// Hardened with Local Analyzer, Privacy Gating & Safe DOM APIs

(function () {
  'use strict';

  console.log('[AegisHer] Core Protection Suite Initialized.');

  // Cache for URL link evaluation results
  const linkRiskCache = new Map();
  const scannedUrls = new Set();
  let currentDetectedThreatCount = 0;
  let isShieldGloballyActive = true;
  let isLocalAIActive = true;
  let hasVaultedThisSession = false;

  const WHITELISTED_DOMAINS = [
    'google.com',
    'claude.ai',
    'github.com',
    'chatgpt.com',
    'dcode.fr',
    'base64decode.org'
  ];

  const IGNORED_UI_WORDS = new Set(['code', 'upload', 'decode', 'chat', 'project', 'help', 'cipher', 'decoder']);

  function isCurrentSiteWhitelisted() {
    try {
      const hostname = window.location.hostname.toLowerCase();
      return WHITELISTED_DOMAINS.some(domain => hostname === domain || hostname.endsWith('.' + domain));
    } catch (e) {
      return false;
    }
  }

  let scanTimeout = null;
  function scheduleLinkScan() {
    if (scanTimeout) return;
    scanTimeout = setTimeout(() => {
      scanTimeout = null;
      const links = document.querySelectorAll('a[href]');
      links.forEach(link => {
        const href = link.getAttribute('href');
        if (href && !href.startsWith('#') && !href.startsWith('javascript:')) {
          scannedUrls.add(link.href);
        }
      });
    }, 500);
  }

  function scanLinksOnPage() {
    scheduleLinkScan();
    return scannedUrls.size;
  }

  // Safe text escaping helper for DOM rendering
  function escapeText(str) {
    if (!str) return '';
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#039;');
  }

  // Initialize from chrome.storage.local BEFORE injecting UI or running scanners
  try {
    if (chrome.runtime?.id) {
      chrome.storage.local.get({ aegis_shield_active: true, aegis_privacy_settings: null }, (res) => {
        if (!chrome.runtime?.id) return;
        isShieldGloballyActive = res.aegis_shield_active !== false;

        const privacy = res.aegis_privacy_settings || {};
        isLocalAIActive = privacy.localActive !== false;

        if (!isShieldGloballyActive) {
          removeShieldWidgetAndAlerts();
        } else {
          init();
        }
      });
    }
  } catch (e) {
    console.warn('[AegisHer] Extension context invalidated on load:', e);
  }

  // Listen for real-time messages from extension popup or background worker
  if (chrome.runtime?.onMessage) {
    chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
      if (!chrome.runtime?.id) return;
      if (message.action === 'TOGGLE_GLOBAL_SHIELD') {
        isShieldGloballyActive = message.shieldActive;
        if (!isShieldGloballyActive) {
          removeShieldWidgetAndAlerts();
        } else {
          location.reload();
        }
      } else if (message.action === 'PRIVACY_SETTINGS_CHANGED') {
        if (message.settings) {
          isLocalAIActive = message.settings.localActive !== false;
        }
      } else if (message.action === 'SHOW_HONEYPOT_BETA_BANNER') {
        showHoneypotBetaBanner();
      }
    });
  }

  function removeShieldWidgetAndAlerts() {
    const widget = document.getElementById('aegis-shield-widget');
    if (widget) widget.remove();
    const toast = document.getElementById('aegis-toast-alert');
    if (toast) toast.remove();
    const modal = document.getElementById('aegis-risk-modal-overlay');
    if (modal) modal.remove();
    const hpToast = document.getElementById('aegis-honeypot-beta-toast');
    if (hpToast) hpToast.remove();
    const badges = document.querySelectorAll('[id*="aegis"], [class*="aegis-badge"], [class*="aegis-shield"]');
    badges.forEach(b => b.remove());
  }

  // Ensure LocalAnalyzer is initialized
  if (typeof LocalAnalyzer !== 'undefined' && LocalAnalyzer.loadThreatModel) {
    LocalAnalyzer.loadThreatModel().catch(err => {
      console.warn('[AegisHer] Threat model load failure in content script:', err);
    });
  }

  // Listen for Live Tab Metric requests from popup
  if (chrome.runtime?.onMessage) {
    chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
      if (!chrome.runtime?.id) return;
      if (request.action === 'GET_LIVE_TAB_STATS') {
        sendResponse({ linksScanned: scannedUrls.size || document.links.length || 0 });
        return false;
      }
    });
  }

  // Draggable Handler for Shield Widget
  function enableWidgetDragging(widget) {
    let isDragging = false;
    let startX, startY;
    let startLeft, startTop;

    widget.addEventListener('mousedown', (e) => {
      if (e.button !== 0) return;
      isDragging = true;
      startX = e.clientX;
      startY = e.clientY;

      const rect = widget.getBoundingClientRect();
      startLeft = rect.left;
      startTop = rect.top;

      widget.style.setProperty('right', 'auto', 'important');
      widget.style.setProperty('bottom', 'auto', 'important');
      widget.style.setProperty('left', `${startLeft}px`, 'important');
      widget.style.setProperty('top', `${startTop}px`, 'important');
      widget.style.setProperty('cursor', 'grabbing', 'important');

      function onMouseMove(event) {
        if (!isDragging) return;
        event.preventDefault();

        const deltaX = event.clientX - startX;
        const deltaY = event.clientY - startY;

        let newLeft = startLeft + deltaX;
        let newTop = startTop + deltaY;

        const maxLeft = window.innerWidth - widget.offsetWidth - 12;
        const maxTop = window.innerHeight - widget.offsetHeight - 12;

        newLeft = Math.max(12, Math.min(newLeft, maxLeft));
        newTop = Math.max(12, Math.min(newTop, maxTop));

        widget.style.setProperty('left', `${newLeft}px`, 'important');
        widget.style.setProperty('top', `${newTop}px`, 'important');
      }

      function onMouseUp() {
        if (!isDragging) return;
        isDragging = false;
        widget.style.setProperty('cursor', 'grab', 'important');
        window.removeEventListener('mousemove', onMouseMove);
        window.removeEventListener('mouseup', onMouseUp);
      }

      window.addEventListener('mousemove', onMouseMove);
      window.addEventListener('mouseup', onMouseUp);
    });
  }

  // Floating Shield Indicator
  function injectShieldWidget() {
    if (!chrome.runtime?.id || !isShieldGloballyActive) return;
    if (document.getElementById('aegis-shield-widget')) return;

    const shield = document.createElement('div');
    shield.id = 'aegis-shield-widget';
    shield.title = 'AegisHer Real-Time AI Security Shield Active';

    const dot = document.createElement('span');
    dot.className = 'aegis-dot';

    const textSpan = document.createElement('span');
    textSpan.className = 'aegis-text';
    textSpan.textContent = '🛡️ AegisHer AI Shield — ON';

    shield.appendChild(dot);
    shield.appendChild(textSpan);

    document.body.appendChild(shield);
    enableWidgetDragging(shield);
  }

  function updateShieldState(alertMode, message) {
    if (!chrome.runtime?.id || !isShieldGloballyActive) return;
    const shield = document.getElementById('aegis-shield-widget');
    if (!shield) return;

    const textSpan = shield.querySelector('.aegis-text');
    if (alertMode) {
      shield.classList.add('aegis-alert-state');
      if (textSpan) textSpan.textContent = message || '🚨 AegisHer — THREAT DETECTED';
    } else {
      shield.classList.remove('aegis-alert-state');
      if (textSpan) textSpan.textContent = '🛡️ AegisHer AI Shield — ON';
    }
  }

  function getAnchorElement(target) {
    let current = target;
    while (current && current !== document) {
      if (current.tagName === 'A' && current.href) {
        return current;
      }
      current = current.parentElement;
    }
    return null;
  }

  // Link Hover Listener
  document.addEventListener('mouseover', (e) => {
    if (!chrome.runtime?.id || !isShieldGloballyActive || !isLocalAIActive) return;
    const anchor = getAnchorElement(e.target);
    if (!anchor || !anchor.href) return;

    const url = anchor.href;
    if (url.startsWith('javascript:') || url.startsWith('#')) return;

    const applyRiskStyle = (score) => {
      if (score >= 60) {
        anchor.style.outline = '2px dashed #ef4444';
        anchor.title = `[AegisHer Risk Warning: ${score}/100] High Risk Link!`;
      }
    };

    if (linkRiskCache.has(url)) {
      const cached = linkRiskCache.get(url);
      if (cached) applyRiskStyle(cached.score);
    } else {
      // Local URL heuristic scoring directly in content script or background
      if (typeof LocalAnalyzer !== 'undefined' && LocalAnalyzer.calculateUrlRiskScore) {
        const result = LocalAnalyzer.calculateUrlRiskScore(url);
        linkRiskCache.set(url, result);
        applyRiskStyle(result.score);
      } else {
        try {
          chrome.runtime.sendMessage({ action: 'ANALYZE_LINK', url: url }, (response) => {
            if (chrome.runtime.lastError || !response) return;
            linkRiskCache.set(url, response);
            applyRiskStyle(response.score);
          });
        } catch (err) { }
      }
    }
  }, true);

  // Link Click Interceptor
  document.addEventListener('click', (e) => {
    if (!chrome.runtime?.id || !isShieldGloballyActive || !isLocalAIActive) return;
    const anchor = getAnchorElement(e.target);
    if (!anchor || !anchor.href) return;

    const url = anchor.href;
    if (url.startsWith('javascript:') || url.startsWith('#')) return;

    const checkAndIntercept = (risk) => {
      if (risk && risk.score >= 60) {
        e.preventDefault();
        e.stopPropagation();
        if (risk.score >= 80) {
          currentDetectedThreatCount += 1;
        }
        showRiskWarningModal(url, risk.score, risk.riskLevel, risk.factors);
        return true;
      }
      return false;
    };

    if (linkRiskCache.has(url)) {
      if (checkAndIntercept(linkRiskCache.get(url))) return;
    } else if (typeof LocalAnalyzer !== 'undefined' && LocalAnalyzer.calculateUrlRiskScore) {
      const risk = LocalAnalyzer.calculateUrlRiskScore(url);
      linkRiskCache.set(url, risk);
      if (checkAndIntercept(risk)) return;
    }
  }, true);

  // Hardened Safe DOM Risk Warning Modal (Prevents XSS)
  function showRiskWarningModal(url, score, riskLevel, factors) {
    if (!chrome.runtime?.id || !isShieldGloballyActive) return;
    if (document.getElementById('aegis-risk-modal-overlay')) return;

    const overlay = document.createElement('div');
    overlay.id = 'aegis-risk-modal-overlay';

    const modal = document.createElement('div');
    modal.id = 'aegis-risk-modal';

    // Header
    const header = document.createElement('div');
    header.className = 'aegis-modal-header';

    const icon = document.createElement('span');
    icon.className = 'aegis-modal-icon';
    icon.textContent = '⚠️';

    const headerText = document.createElement('div');
    const title = document.createElement('h3');
    title.className = 'aegis-modal-title';
    title.textContent = 'High Risk Link Detected';

    const sub = document.createElement('span');
    sub.style.cssText = 'font-size: 12px; color: #94a3b8;';
    sub.textContent = 'AegisHer Local Threat Interceptor';

    headerText.appendChild(title);
    headerText.appendChild(sub);
    header.appendChild(icon);
    header.appendChild(headerText);
    modal.appendChild(header);

    // URL container (safe textContent)
    const urlDiv = document.createElement('div');
    urlDiv.className = 'aegis-modal-url';
    urlDiv.textContent = url;
    modal.appendChild(urlDiv);

    // Score box
    const scoreBox = document.createElement('div');
    scoreBox.className = 'aegis-score-box';

    const scoreLabel = document.createElement('span');
    scoreLabel.style.cssText = 'font-size: 13px; font-weight: 600;';
    scoreLabel.textContent = 'Calculated Threat Score';

    const scoreVal = document.createElement('span');
    scoreVal.style.cssText = 'font-size: 16px; font-weight: 800; color: #ef4444;';
    scoreVal.textContent = `${score} / 100 (${riskLevel})`;

    scoreBox.appendChild(scoreLabel);
    scoreBox.appendChild(scoreVal);
    modal.appendChild(scoreBox);

    // Score bar
    const barBg = document.createElement('div');
    barBg.className = 'aegis-score-bar-bg';
    const barFill = document.createElement('div');
    barFill.className = 'aegis-score-bar-fill';
    barFill.style.width = `${Math.min(100, Math.max(0, score))}%`;
    barBg.appendChild(barFill);
    modal.appendChild(barBg);

    // Factors list
    const factorsDiv = document.createElement('div');
    factorsDiv.className = 'aegis-factors-list';
    const factorsTitle = document.createElement('strong');
    factorsTitle.textContent = 'Risk Indicators Detected:';
    factorsDiv.appendChild(factorsTitle);

    if (factors && factors.length > 0) {
      const ul = document.createElement('ul');
      factors.forEach(f => {
        const li = document.createElement('li');
        li.textContent = f;
        ul.appendChild(li);
      });
      factorsDiv.appendChild(ul);
    } else {
      const p = document.createElement('p');
      p.textContent = 'Suspicious URL structures detected.';
      factorsDiv.appendChild(p);
    }
    modal.appendChild(factorsDiv);

    // Actions
    const actions = document.createElement('div');
    actions.className = 'aegis-modal-actions';

    const proceedBtn = document.createElement('button');
    proceedBtn.className = 'aegis-btn aegis-btn-proceed';
    proceedBtn.textContent = 'Proceed Anyway';
    proceedBtn.addEventListener('click', () => {
      overlay.remove();
      window.location.href = url;
    });

    const cancelBtn = document.createElement('button');
    cancelBtn.className = 'aegis-btn aegis-btn-cancel';
    cancelBtn.textContent = 'Cancel (Stay Safe)';
    cancelBtn.addEventListener('click', () => {
      overlay.remove();
    });

    actions.appendChild(proceedBtn);
    actions.appendChild(cancelBtn);
    modal.appendChild(actions);

    overlay.appendChild(modal);
    document.body.appendChild(overlay);
  }

  function isIgnoredUIContent(text) {
    if (!text) return true;
    const clean = text.trim().toLowerCase();
    if (IGNORED_UI_WORDS.has(clean)) return true;
    const words = clean.split(/\s+/);
    if (words.length <= 3 && words.every(w => IGNORED_UI_WORDS.has(w))) return true;
    return false;
  }

  function getCandidateTextBlocks(customText) {
    const blocks = [];
    if (customText && typeof customText === 'string' && customText.trim().length >= 8) {
      if (!isIgnoredUIContent(customText)) {
        blocks.push(customText.trim());
      }
    }

    if (!document.body) return blocks;

    const selectors = [
      '[class*="message"]', '[class*="comment"]', '[class*="post"]', '[class*="chat"]',
      'p', 'article', 'section', 'li', 'textarea', 'input[type="text"]', '[contenteditable="true"]'
    ];

    const elements = document.body.querySelectorAll(selectors.join(','));
    const seen = new Set();

    elements.forEach(el => {
      if (el.closest('header, nav, footer, script, style, svg, button, [id*="aegis"]')) return;

      const txt = (el.value || el.innerText || el.textContent || '').trim();
      if (txt.length >= 8 && txt.length <= 1500 && !seen.has(txt) && !isIgnoredUIContent(txt)) {
        seen.add(txt);
        blocks.push(txt);
      }
    });

    return blocks;
  }

  function scanPageTextThreats(customText) {
    if (!chrome.runtime?.id || !isShieldGloballyActive || !isLocalAIActive) return;

    if (isCurrentSiteWhitelisted()) {
      if (typeof updateShieldState === 'function') updateShieldState(false);
      return;
    }

    const blocks = getCandidateTextBlocks(customText);
    if (!blocks || blocks.length === 0) {
      if (typeof updateShieldState === 'function') updateShieldState(false);
      return;
    }

    let detectedThreat = null;

    for (const blockText of blocks) {
      // Use LocalAnalyzer module
      if (typeof LocalAnalyzer !== 'undefined' && LocalAnalyzer.analyzeTextLocally) {
        const result = LocalAnalyzer.analyzeTextLocally(blockText);
        if (result && result.score >= 80 && result.category !== 'SAFE') {
          detectedThreat = result;
          break;
        }
      }
    }

    if (!detectedThreat || detectedThreat.score < 80) {
      if (typeof updateShieldState === 'function') updateShieldState(false);
      return;
    }

    const totalScore = detectedThreat.score;
    const primaryCategory = detectedThreat.category;
    const snippet = detectedThreat.snippet;

    if (totalScore >= 80 && !hasVaultedThisSession) {
      showToastAlert('🚨 AegisHer Shield: ' + primaryCategory.replace(/_/g, ' ') + ' (' + totalScore + '/100) — Evidence Vaulted');
      updateShieldState(true, '🚨 AegisHer — THREAT VAULTED (' + totalScore + '/100)');

      try {
        chrome.runtime.sendMessage({
          action: 'THREAT_DETECTED',
          score: totalScore,
          threatType: primaryCategory,
          matches: detectedThreat.matches,
          snippet: snippet,
          url: window.location.href,
          title: document.title || 'Security Incident'
        });
      } catch (e) {
        console.warn('[AegisHer] Threat alert delivery notice:', e);
      }

      hasVaultedThisSession = true;
      currentDetectedThreatCount += 1;
    }
  }

  // Safe DOM Toast Alert (Prevents XSS)
  function showToastAlert(message) {
    if (!chrome.runtime?.id || !isShieldGloballyActive) return;
    if (document.getElementById('aegis-toast-alert')) return;

    const toast = document.createElement('div');
    toast.id = 'aegis-toast-alert';

    const icon = document.createElement('span');
    icon.style.fontSize = '18px';
    icon.textContent = '🛡️';

    const body = document.createElement('div');
    const strong = document.createElement('strong');
    strong.textContent = 'AegisHer Real-Time Alert';

    const desc = document.createElement('div');
    desc.style.cssText = 'font-size: 12px; color: #cbd5e1; margin-top: 2px;';
    desc.textContent = message;

    body.appendChild(strong);
    body.appendChild(desc);
    toast.appendChild(icon);
    toast.appendChild(body);

    document.body.appendChild(toast);
    setTimeout(() => {
      if (toast) toast.remove();
    }, 6000);
  }

  function showHoneypotBetaBanner() {
    if (!chrome.runtime?.id || !isShieldGloballyActive) return;
    if (document.getElementById('aegis-honeypot-beta-toast')) return;

    const toast = document.createElement('div');
    toast.id = 'aegis-honeypot-beta-toast';
    toast.style.cssText = `
      position: fixed;
      bottom: 24px;
      right: 24px;
      z-index: 2147483647;
      background: rgba(15, 23, 42, 0.95);
      border: 1px solid rgba(59, 130, 246, 0.5);
      color: #f8fafc;
      padding: 12px 18px;
      border-radius: 10px;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      font-size: 13px;
      font-weight: 500;
      box-shadow: 0 10px 25px rgba(0, 0, 0, 0.3);
      display: flex;
      align-items: center;
      gap: 10px;
    `;

    const icon = document.createElement('span');
    icon.style.fontSize = '16px';
    icon.textContent = '🛡️';

    const body = document.createElement('div');
    const title = document.createElement('strong');
    title.textContent = 'AegisHer Honeypot AI (Beta)';

    const text = document.createElement('div');
    text.style.cssText = 'font-size: 11px; color: #93c5fd; margin-top: 2px;';
    text.textContent = 'Masking active credentials and preserving forensic metadata.';

    body.appendChild(title);
    body.appendChild(text);
    toast.appendChild(icon);
    toast.appendChild(body);

    document.body.appendChild(toast);
    setTimeout(() => {
      if (toast) toast.remove();
    }, 4500);
  }

  let isInitialized = false;
  let textScanTimeout = null;
  function scheduleTextScan() {
    if (textScanTimeout) return;
    textScanTimeout = setTimeout(() => {
      textScanTimeout = null;
      scanPageTextThreats();
    }, 500);
  }

  function init() {
    if (isInitialized) return;
    if (!chrome.runtime?.id || !isShieldGloballyActive) return;
    isInitialized = true;

    injectShieldWidget();
    scheduleLinkScan();
    scanPageTextThreats();

    // Observe DOM mutations for incoming chat messages
    // Ignore mutations originating from AegisHer UI elements
    const observer = new MutationObserver((mutations) => {
      if (!chrome.runtime?.id || !isShieldGloballyActive) return;
      const isAegisMutation = mutations.every(mutation => {
        const target = mutation.target;
        if (!target) return true;
        const targetId = target.id || '';
        if (typeof targetId === 'string' && targetId.startsWith('aegis-')) return true;
        if (target.closest && target.closest('[id*="aegis"]')) return true;
        return false;
      });

      if (isAegisMutation) return;

      scheduleLinkScan();
      scheduleTextScan();
    });

    if (document.body) {
      observer.observe(document.body, { childList: true, subtree: true, characterData: true });
    }

    // Typing scanner
    let typingTimer = null;
    document.addEventListener('input', (e) => {
      if (!chrome.runtime?.id || !isShieldGloballyActive) return;
      const target = e.target;
      if (!target) return;

      const isInputOrTextarea = target.tagName === 'INPUT' || target.tagName === 'TEXTAREA';
      const isContentEditable = target.isContentEditable || target.getAttribute('contenteditable') === 'true';

      if (isInputOrTextarea || isContentEditable) {
        clearTimeout(typingTimer);
        typingTimer = setTimeout(() => {
          if (!chrome.runtime?.id || !isShieldGloballyActive) return;
          const typedText = target.value || target.innerText || target.textContent || '';
          if (typedText.trim().length >= 8) {
            scanPageTextThreats(typedText);
          }
        }, 350);
      }
    }, true);

    window.addEventListener('load', () => {
      scheduleLinkScan();
      setTimeout(scanPageTextThreats, 800);
    });
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', () => {
      if (chrome.runtime?.id && isShieldGloballyActive) init();
    });
  } else {
    if (chrome.runtime?.id && isShieldGloballyActive) init();
  }

  window.__AegisHerTestScan = scanPageTextThreats;
})();
