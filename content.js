// AegisHer Content Script (Core Protection Suite)
// Hardened with Local Analyzer, Privacy Gating & Safe DOM APIs

(function () {
  'use strict';

  console.log('[AegisHer] Core Protection Suite Initialized.');

  // Cache for URL link evaluation results
  const linkRiskCache = new Map();
  const scannedUrls = new Set();
  const scannedNodes = new WeakSet();
  const pendingScanNodes = new Set();
  const alertedSignatures = new Set();
  let currentDetectedThreatCount = 0;
  let isShieldGloballyActive = true;
  let hasLoadedShieldState = false;
  let isLocalAIActive = true;
  let domObserver = null;
  let isMonitoringActive = false;
  let linkScanTimeout = null;
  let textScanTimeout = null;
  let typingTimer = null;
  let globalListenersAttached = false;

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

  function scheduleLinkScan() {
    if (!isShieldGloballyActive || linkScanTimeout) return;
    linkScanTimeout = setTimeout(() => {
      linkScanTimeout = null;
      if (!chrome.runtime?.id || !isShieldGloballyActive) return;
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
        hasLoadedShieldState = true;
        isShieldGloballyActive = res.aegis_shield_active !== false;

        const privacy = res.aegis_privacy_settings || {};
        isLocalAIActive = privacy.localActive !== false;

        if (!isShieldGloballyActive) {
          stopMonitoring();
        } else {
          startMonitoring();
        }
      });
    }
  } catch (e) {
    console.warn('[AegisHer] Extension context invalidated on load:', e);
  }

  // Listen for chrome.storage.onChanged so popup/dashboard/content script stay in sync immediately
  if (chrome.storage?.onChanged) {
    chrome.storage.onChanged.addListener((changes, area) => {
      if (area !== 'local' || !chrome.runtime?.id) return;
      if (changes.aegis_shield_active !== undefined) {
        const nextActive = changes.aegis_shield_active.newValue !== false;
        if (nextActive !== isShieldGloballyActive) {
          isShieldGloballyActive = nextActive;
          if (!isShieldGloballyActive) {
            stopMonitoring();
          } else {
            startMonitoring();
          }
        }
      }
      if (changes.aegis_privacy_settings !== undefined) {
        const privacy = changes.aegis_privacy_settings.newValue || {};
        isLocalAIActive = privacy.localActive !== false;
      }
    });
  }

  // Listen for real-time messages from extension popup or background worker
  if (chrome.runtime?.onMessage) {
    chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
      if (!chrome.runtime?.id) return;
      if (message.action === 'TOGGLE_GLOBAL_SHIELD') {
        isShieldGloballyActive = message.shieldActive !== false;
        if (!isShieldGloballyActive) {
          stopMonitoring();
        } else {
          startMonitoring();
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
      if (e.target && e.target.closest && e.target.closest('.aegis-close-btn')) return;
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
    if (!chrome.runtime?.id || !isShieldGloballyActive || !document.body) return;
    if (document.getElementById('aegis-shield-widget')) return;

    const shield = document.createElement('div');
    shield.id = 'aegis-shield-widget';
    shield.title = 'AegisHer Real-Time AI Security Shield Active';

    const dot = document.createElement('span');
    dot.className = 'aegis-dot';

    const textSpan = document.createElement('span');
    textSpan.className = 'aegis-text';
    textSpan.textContent = '🛡️ AegisHer AI Shield — ON';

    const closeBtn = document.createElement('button');
    closeBtn.type = 'button';
    closeBtn.className = 'aegis-close-btn';
    closeBtn.setAttribute('aria-label', 'Dismiss threat alert');
    closeBtn.title = 'Dismiss alert';
    closeBtn.textContent = '×';
    closeBtn.addEventListener('click', (e) => {
      e.preventDefault();
      e.stopPropagation();
      updateShieldState(false);
    });

    shield.appendChild(dot);
    shield.appendChild(textSpan);
    shield.appendChild(closeBtn);

    document.body.appendChild(shield);
    enableWidgetDragging(shield);
  }

  function updateShieldState(alertMode, message) {
    if (!chrome.runtime?.id || !isShieldGloballyActive) return;
    injectShieldWidget();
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

  const SKIPPED_TAGS = new Set(['SCRIPT', 'STYLE', 'NOSCRIPT', 'SVG', 'INPUT', 'TEXTAREA', 'SELECT', 'OPTION', 'BUTTON', 'HEAD', 'META', 'LINK']);

  function isAegisNode(node) {
    if (!node) return false;
    const el = node.nodeType === 1 ? node : node.parentElement;
    if (!el) return false;
    if (typeof el.id === 'string' && el.id.startsWith('aegis-')) return true;
    if (el.closest && el.closest('[id^="aegis-"], [id*="aegis-"], [class*="aegis-shield"], [class*="aegis-toast"], [class*="aegis-modal"]')) {
      return true;
    }
    return false;
  }

  function shouldSkipElement(el) {
    if (!el || el.nodeType !== 1) return true;
    if (SKIPPED_TAGS.has(el.tagName)) return true;
    if (isAegisNode(el)) return true;
    if (el.closest && el.closest('script, style, noscript, svg, input, textarea, [id^="aegis-"]')) return true;
    return false;
  }

  function isElementVisible(el) {
    if (!el || !el.isConnected) return false;
    const style = window.getComputedStyle ? window.getComputedStyle(el) : null;
    if (style && (style.display === 'none' || style.visibility === 'hidden')) return false;
    return true;
  }

  function analyzeAndReportText(text, sourceEl) {
    if (!chrome.runtime?.id || !isShieldGloballyActive || !isLocalAIActive) return false;
    if (isCurrentSiteWhitelisted()) return false;
    if (!text || text.length < 8 || isIgnoredUIContent(text)) return false;

    if (typeof LocalAnalyzer === 'undefined' || !LocalAnalyzer.analyzeTextLocally) return false;

    const result = LocalAnalyzer.analyzeTextLocally(text);
    if (!result || result.score < 80 || result.category === 'SAFE') return false;

    const totalScore = result.score;
    const primaryCategory = result.category;
    const snippet = result.snippet || text.substring(0, 300);
    const sig = `${primaryCategory}:${snippet.trim().toLowerCase().slice(0, 80)}`;

    if (alertedSignatures.has(sig)) return false;
    alertedSignatures.add(sig);

    if (sourceEl && sourceEl.nodeType === 1) {
      scannedNodes.add(sourceEl);
    }

    showToastAlert('🚨 AegisHer Shield: ' + primaryCategory.replace(/_/g, ' ') + ' (' + totalScore + '/100) — Evidence Vaulted');
    updateShieldState(true, '🚨 AegisHer — THREAT VAULTED (' + totalScore + '/100)');

    try {
      chrome.runtime.sendMessage({
        action: 'THREAT_DETECTED',
        score: totalScore,
        threatType: primaryCategory,
        matches: result.matches,
        snippet: snippet,
        url: window.location.href,
        title: document.title || 'Security Incident'
      });
    } catch (e) {
      console.warn('[AegisHer] Threat alert delivery notice:', e);
    }

    currentDetectedThreatCount += 1;
    return true;
  }

  function getCandidateElementsFromRoot(root) {
    const elements = [];
    if (!root || root.nodeType !== 1) return elements;
    if (shouldSkipElement(root)) return elements;

    const selectors = [
      '[class*="message"]', '[class*="comment"]', '[class*="post"]', '[class*="chat"]',
      '[data-testid*="msg"]', '[role="row"]', 'p', 'article', 'section', 'li',
      'span[dir="ltr"]', 'div[dir="ltr"]', '[contenteditable="true"]'
    ];

    if (root.matches && root.matches(selectors.join(','))) {
      elements.push(root);
    }
    if (root.querySelectorAll) {
      root.querySelectorAll(selectors.join(',')).forEach(el => {
        if (!shouldSkipElement(el)) elements.push(el);
      });
    }
    // Also consider leaf text containers added dynamically (e.g. generic chat bubbles)
    if (elements.length === 0 && root.textContent && root.textContent.trim().length >= 8 && root.textContent.trim().length <= 1500) {
      elements.push(root);
    }

    return elements;
  }

  function scanPageTextThreats(customText) {
    if (!chrome.runtime?.id || !isShieldGloballyActive || !isLocalAIActive) return;
    if (isCurrentSiteWhitelisted()) return;

    if (customText && typeof customText === 'string' && customText.trim().length >= 8) {
      if (analyzeAndReportText(customText.trim())) return;
    }

    if (!document.body) return;

    const candidates = getCandidateElementsFromRoot(document.body);
    const seenTexts = new Set();

    for (const el of candidates) {
      if (scannedNodes.has(el) || shouldSkipElement(el) || !isElementVisible(el)) continue;

      const txt = (el.innerText || el.textContent || '').trim();
      if (txt.length < 8 || txt.length > 1500) continue;

      // Mark scanned so we don't keep re-scanning static benign DOM elements
      scannedNodes.add(el);

      if (seenTexts.has(txt) || isIgnoredUIContent(txt)) continue;
      seenTexts.add(txt);

      analyzeAndReportText(txt, el);
    }
  }

  function scanPendingNodes() {
    if (!chrome.runtime?.id || !isShieldGloballyActive || !isLocalAIActive) {
      pendingScanNodes.clear();
      return;
    }
    if (isCurrentSiteWhitelisted()) {
      pendingScanNodes.clear();
      return;
    }

    const nodes = Array.from(pendingScanNodes);
    pendingScanNodes.clear();

    const seenTexts = new Set();

    for (const node of nodes) {
      if (!node || !node.isConnected) continue;
      if (isAegisNode(node)) continue;

      const rootEl = node.nodeType === 1 ? node : node.parentElement;
      if (!rootEl || shouldSkipElement(rootEl) || !isElementVisible(rootEl)) continue;

      const candidates = getCandidateElementsFromRoot(rootEl);
      for (const el of candidates) {
        if (scannedNodes.has(el) || shouldSkipElement(el) || !isElementVisible(el)) continue;
        const txt = (el.innerText || el.textContent || '').trim();
        if (txt.length < 8 || txt.length > 1500) continue;

        scannedNodes.add(el);
        if (seenTexts.has(txt) || isIgnoredUIContent(txt)) continue;
        seenTexts.add(txt);

        analyzeAndReportText(txt, el);
      }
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

  function schedulePendingScan() {
    if (!isShieldGloballyActive) return;
    if (textScanTimeout) clearTimeout(textScanTimeout);
    textScanTimeout = setTimeout(() => {
      textScanTimeout = null;
      scanPendingNodes();
    }, 350);
  }

  function handleDomMutations(mutations) {
    if (!chrome.runtime?.id || !isShieldGloballyActive || !isLocalAIActive) return;

    let hasRelevantMutation = false;

    for (const mutation of mutations) {
      if (isAegisNode(mutation.target)) continue;

      if (mutation.type === 'childList') {
        mutation.addedNodes.forEach(node => {
          if (node.nodeType === 1) {
            if (shouldSkipElement(node)) return;
            pendingScanNodes.add(node);
            hasRelevantMutation = true;
          } else if (node.nodeType === 3 && node.textContent && node.textContent.trim().length >= 8) {
            const parent = node.parentElement;
            if (parent && !shouldSkipElement(parent)) {
              pendingScanNodes.add(parent);
              hasRelevantMutation = true;
            }
          }
        });
      } else if (mutation.type === 'characterData') {
        const parent = mutation.target && mutation.target.parentElement;
        if (parent && !shouldSkipElement(parent)) {
          // Text changed inside an existing node, allow re-scanning this updated element
          scannedNodes.delete(parent);
          pendingScanNodes.add(parent);
          hasRelevantMutation = true;
        }
      }
    }

    if (hasRelevantMutation) {
      scheduleLinkScan();
      schedulePendingScan();
    }
  }

  function attachGlobalListeners() {
    if (globalListenersAttached) return;
    globalListenersAttached = true;

    // Typing scanner
    document.addEventListener('input', (e) => {
      if (!chrome.runtime?.id || !isShieldGloballyActive || !isLocalAIActive) return;
      const target = e.target;
      if (!target || isAegisNode(target)) return;

      const isInputOrTextarea = target.tagName === 'INPUT' || target.tagName === 'TEXTAREA';
      const isContentEditable = target.isContentEditable || target.getAttribute('contenteditable') === 'true';

      if (isInputOrTextarea || isContentEditable) {
        clearTimeout(typingTimer);
        typingTimer = setTimeout(() => {
          if (!chrome.runtime?.id || !isShieldGloballyActive || !isLocalAIActive) return;
          const typedText = target.value || target.innerText || target.textContent || '';
          if (typedText.trim().length >= 8) {
            analyzeAndReportText(typedText.trim(), target);
          }
        }, 350);
      }
    }, true);

    window.addEventListener('load', () => {
      if (!isShieldGloballyActive) return;
      scheduleLinkScan();
      setTimeout(scanPageTextThreats, 800);
    });
  }

  function startMonitoring() {
    if (!chrome.runtime?.id || !isShieldGloballyActive) return;
    if (isMonitoringActive) return;
    isMonitoringActive = true;

    attachGlobalListeners();
    injectShieldWidget();
    scheduleLinkScan();
    scanPageTextThreats();

    if (document.body) {
      if (!domObserver) {
        domObserver = new MutationObserver(handleDomMutations);
      }
      domObserver.observe(document.body, {
        childList: true,
        subtree: true,
        characterData: true
      });
    }
  }

  function stopMonitoring() {
    isMonitoringActive = false;

    if (domObserver) {
      domObserver.disconnect();
    }
    if (textScanTimeout) {
      clearTimeout(textScanTimeout);
      textScanTimeout = null;
    }
    if (linkScanTimeout) {
      clearTimeout(linkScanTimeout);
      linkScanTimeout = null;
    }
    if (typingTimer) {
      clearTimeout(typingTimer);
      typingTimer = null;
    }
    pendingScanNodes.clear();
    removeShieldWidgetAndAlerts();
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', () => {
      if (chrome.runtime?.id && hasLoadedShieldState && isShieldGloballyActive) startMonitoring();
    });
  }

  window.__AegisHerTestScan = scanPageTextThreats;
})();
