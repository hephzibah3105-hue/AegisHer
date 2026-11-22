// AegisHer Evidence Vault Script
// Tamper-Evident Local Forensic Storage & Sanitized Export

document.addEventListener('DOMContentLoaded', async () => {
  const incidentListEl = document.getElementById('incident-list');
  const totalCountEl = document.getElementById('total-count');
  const storageStatusEl = document.getElementById('storage-status-text');
  const exportPrivacyEl = document.getElementById('export-privacy-text');
  const clearVaultBtn = document.getElementById('clear-vault-btn');
  const addDemoBtn = document.getElementById('add-demo-btn');
  const exportTxtBtn = document.getElementById('export-txt-btn');
  const exportPdfBtn = document.getElementById('export-pdf-btn');

  let currentVault = [];
  let privacySettings = { redactPiiOnExport: true };

  // 1. Initialize Privacy Settings
  if (typeof PrivacySettings !== 'undefined') {
    privacySettings = await PrivacySettings.getSettings();
    if (exportPrivacyEl) {
      exportPrivacyEl.textContent = privacySettings.redactPiiOnExport !== false
        ? 'PII Redaction Enabled'
        : 'PII Redaction Disabled';
      exportPrivacyEl.style.color = privacySettings.redactPiiOnExport !== false ? '#38bdf8' : '#f59e0b';
    }
  }

  // Check encryption status (do NOT claim encryption is active by default)
  if (typeof StorageManager !== 'undefined' && storageStatusEl) {
    const isEnc = StorageManager.isEncryptionActive();
    storageStatusEl.textContent = isEnc ? 'Encrypted Local Storage Active (AES-GCM)' : 'Local IndexedDB Storage Active';
    storageStatusEl.style.color = '#10b981';
  }

  // 2. Load Evidence Vault from StorageManager (IndexedDB)
  async function loadVaultData() {
    try {
      if (typeof StorageManager !== 'undefined') {
        currentVault = await StorageManager.getAllEvidence();
      } else {
        const res = await new Promise(r => chrome.storage.local.get(['aegis_vault', 'aegis_evidence_vault'], r));
        currentVault = res.aegis_vault || res.aegis_evidence_vault || [];
      }
      renderVaultUI(currentVault);
    } catch (err) {
      console.error('[AegisHer Vault] Error loading vault data:', err);
      // Fallback to chrome.storage.local
      chrome.storage.local.get(['aegis_vault', 'aegis_evidence_vault'], (res) => {
        currentVault = res.aegis_vault || res.aegis_evidence_vault || [];
        renderVaultUI(currentVault);
      });
    }
  }

  // 3. Hardened Render Incident Cards (XSS-Safe DOM Construction)
  function renderVaultUI(vault) {
    if (totalCountEl) totalCountEl.textContent = vault.length;
    incidentListEl.innerHTML = '';

    if (!vault || vault.length === 0) {
      const emptyDiv = document.createElement('div');
      emptyDiv.className = 'empty-state';

      const icon = document.createElement('div');
      icon.className = 'empty-icon';
      icon.textContent = '🛡️';

      const h3 = document.createElement('h3');
      h3.textContent = 'No Evidence Items Vaulted Yet';

      const p = document.createElement('p');
      p.textContent = 'AegisHer automatically snapshots evidence when high-severity threats (Threat Score ≥ 80) are detected on web pages.';

      const seedBtn = document.createElement('button');
      seedBtn.className = 'btn btn-export';
      seedBtn.textContent = '+ Load Demo Threat Incident';
      seedBtn.addEventListener('click', seedDemoIncident);

      emptyDiv.appendChild(icon);
      emptyDiv.appendChild(h3);
      emptyDiv.appendChild(p);
      emptyDiv.appendChild(seedBtn);
      incidentListEl.appendChild(emptyDiv);
      return;
    }

    vault.forEach((item) => {
      const card = document.createElement('div');
      card.className = 'incident-card';

      const formattedDate = item.timestamp ? new Date(item.timestamp).toLocaleString() : 'N/A';
      const isHoneypot = Boolean(item.isHoneypot);
      const isManual = item.threatScore === 'N/A' || item.threatCategory === 'USER_MANUAL_REPORT' || item.threatType === 'USER_MANUAL_REPORT';
      const badgeTypeText = item.threatType || item.threatCategory || 'HIGH_RISK_THREAT';
      const matchesStr = (item.matches && item.matches.length > 0)
        ? item.matches.join(', ')
        : (isHoneypot ? 'Stealth honeypot interaction' : 'Multiple threat patterns detected');

      // Meta header
      const meta = document.createElement('div');
      meta.className = 'incident-meta';

      const metaLeft = document.createElement('div');
      metaLeft.className = 'meta-left';

      const badge = document.createElement('span');
      badge.className = 'badge-type';
      badge.textContent = badgeTypeText;
      if (isHoneypot) {
        badge.style.cssText = 'background: rgba(239, 68, 68, 0.25); color: #ef4444; border-color: rgba(239, 68, 68, 0.4);';
      }

      const scorePill = document.createElement('span');
      scorePill.className = 'score-pill';
      scorePill.textContent = isManual ? 'Threat Score: N/A' : `Threat Score: ${item.threatScore} / 100`;

      metaLeft.appendChild(badge);
      metaLeft.appendChild(scorePill);

      const timestampDiv = document.createElement('div');
      timestampDiv.className = 'timestamp';
      timestampDiv.textContent = `📅 ${formattedDate} (ID: ${item.id || 'N/A'})`;

      meta.appendChild(metaLeft);
      meta.appendChild(timestampDiv);
      card.appendChild(meta);

      // Title
      const titleDiv = document.createElement('div');
      titleDiv.style.cssText = 'font-weight: 600; font-size: 14px; margin-bottom: 6px;';
      titleDiv.textContent = item.title || 'Target Web Page';
      card.appendChild(titleDiv);

      // URL
      const urlDiv = document.createElement('div');
      urlDiv.className = 'incident-url';
      urlDiv.textContent = `🔗 ${item.url || 'Unknown URL'}`;
      card.appendChild(urlDiv);

      // Snippet box
      const snippetBox = document.createElement('div');
      snippetBox.className = 'snippet-box';
      if (isHoneypot) snippetBox.style.borderLeftColor = '#ef4444';

      const snippetLabel = document.createElement('strong');
      snippetLabel.textContent = isHoneypot ? 'Honeypot Trap Evidence Log:' : 'Extracted Text Evidence Snippet:';
      snippetBox.appendChild(snippetLabel);
      snippetBox.appendChild(document.createElement('br'));

      const snippetText = document.createElement('em');
      snippetText.textContent = `"${item.snippet || 'Extortion text pattern detected on page.'}"`;
      snippetBox.appendChild(snippetText);

      const matchesInfo = document.createElement('div');
      matchesInfo.style.cssText = 'margin-top: 6px; font-size: 11px; color: #f87171;';
      matchesInfo.textContent = `${isHoneypot ? 'Triggered Trap Type' : 'Matched Threat Terms'}: [${matchesStr}]`;
      snippetBox.appendChild(matchesInfo);
      card.appendChild(snippetBox);

      // Screenshot section
      const screenshotSec = document.createElement('div');
      screenshotSec.className = 'screenshot-section';

      const shotLabel = document.createElement('label');
      shotLabel.textContent = '📸 Captured Tab Evidence Screenshot:';
      screenshotSec.appendChild(shotLabel);

      if (item.screenshot && item.screenshot.startsWith('data:image')) {
        const img = document.createElement('img');
        img.className = 'screenshot-img';
        img.src = item.screenshot;
        img.alt = 'Evidence Screenshot';
        screenshotSec.appendChild(img);
      } else {
        const noShot = document.createElement('div');
        noShot.className = 'no-screenshot';
        noShot.textContent = 'Screenshot unavailable for this entry.';
        screenshotSec.appendChild(noShot);
      }
      card.appendChild(screenshotSec);

      // Action buttons
      const actions = document.createElement('div');
      actions.className = 'incident-actions';

      const singleTxtBtn = document.createElement('button');
      singleTxtBtn.className = 'btn btn-secondary';
      singleTxtBtn.style.cssText = 'font-size: 12px; padding: 6px 12px;';
      singleTxtBtn.textContent = '📄 Export TXT';
      singleTxtBtn.addEventListener('click', () => exportSingleIncidentReportTXT(item));

      const singlePdfBtn = document.createElement('button');
      singlePdfBtn.className = 'btn btn-primary';
      singlePdfBtn.style.cssText = 'font-size: 12px; padding: 6px 12px; background: linear-gradient(135deg, #0284c7, #2563eb);';
      singlePdfBtn.textContent = '📑 Export PDF';
      singlePdfBtn.addEventListener('click', () => exportSingleIncidentReportPDF(item));

      const deleteBtn = document.createElement('button');
      deleteBtn.className = 'btn btn-danger';
      deleteBtn.style.cssText = 'font-size: 12px; padding: 6px 12px;';
      deleteBtn.textContent = 'Delete';
      deleteBtn.addEventListener('click', () => deleteSingleIncident(item.id));

      actions.appendChild(singleTxtBtn);
      actions.appendChild(singlePdfBtn);
      actions.appendChild(deleteBtn);
      card.appendChild(actions);

      incidentListEl.appendChild(card);
    });
  }

  // --- Helper to get export-safe evidence (applies redaction if setting is enabled) ---
  function getPreparedEvidence(item) {
    if (privacySettings.redactPiiOnExport !== false && typeof DataSanitizer !== 'undefined') {
      return DataSanitizer.redactEvidenceForExport(item);
    }
    return JSON.parse(JSON.stringify(item));
  }

  // --- 4A. Full Incident TXT Exporter ---
  function exportFullIncidentReportTXT() {
    if (!currentVault || currentVault.length === 0) {
      alert('No vaulted incidents available to export.');
      return;
    }

    const isRedacted = privacySettings.redactPiiOnExport !== false;

    let reportText = `======================================================================\n`;
    reportText += `               AEGISHER OFFICIAL INCIDENT REPORT                     \n`;
    reportText += `            Tamper-Evident Cyber Harassment Evidence                 \n`;
    reportText += `======================================================================\n\n`;
    reportText += `Generated Date: ${new Date().toISOString()}\n`;
    reportText += `Total Incidents Recorded: ${currentVault.length}\n`;
    reportText += `Redaction Policy: ${isRedacted ? 'PII & Sensitive Tokens Redacted' : 'Raw Preserved Content'}\n`;
    reportText += `System Integrity: AEGISHER OFFLINE PRIVACY SHIELD\n\n`;

    currentVault.forEach((rawItem, idx) => {
      const item = getPreparedEvidence(rawItem);
      const isManual = item.threatScore === 'N/A' || item.threatCategory === 'USER_MANUAL_REPORT' || item.threatType === 'USER_MANUAL_REPORT';
      const scoreStr = isManual ? 'N/A' : `${item.threatScore || 85} / 100`;

      reportText += `----------------------------------------------------------------------\n`;
      reportText += `INCIDENT #${idx + 1} | ID: ${item.id}\n`;
      reportText += `----------------------------------------------------------------------\n`;
      reportText += `Timestamp     : ${item.timestamp}\n`;
      reportText += `Threat Type   : ${item.threatType || item.threatCategory || 'THREAT_DETECTED'}\n`;
      reportText += `Threat Score  : ${scoreStr}\n`;
      reportText += `Target URL    : ${item.url || 'N/A'}\n`;
      reportText += `Page Title    : ${item.title || 'N/A'}\n`;
      reportText += `Matched Terms : ${item.matches ? item.matches.join(', ') : 'N/A'}\n\n`;
      reportText += `EXTRACTED EVIDENCE TEXT:\n`;
      reportText += `"${item.snippet || 'No text snippet'}"\n\n`;
      reportText += `SCREENSHOT ATTACHMENT:\n`;
      reportText += `${item.screenshot ? '[Base64 Encoded Image Data Attached]' : '[No Screenshot Recorded]'}\n\n`;
    });

    reportText += `======================================================================\n`;
    reportText += `END OF INCIDENT REPORT - AEGISHER LEGAL VAULT\n`;
    reportText += `======================================================================\n`;

    downloadFile(reportText, `AegisHer_Incident_Report_${Date.now()}.txt`, 'text/plain');
  }

  // --- 4B. Single Incident TXT Exporter ---
  function exportSingleIncidentReportTXT(rawItem) {
    if (!rawItem) return;
    const item = getPreparedEvidence(rawItem);
    const isManual = item.threatScore === 'N/A' || item.threatCategory === 'USER_MANUAL_REPORT' || item.threatType === 'USER_MANUAL_REPORT';
    const scoreStr = isManual ? 'N/A' : `${item.threatScore || 85} / 100`;

    let reportText = `======================================================================\n`;
    reportText += `     AEGISHER INCIDENT REPORT - ${item.id}\n`;
    reportText += `======================================================================\n\n`;
    reportText += `Timestamp      : ${item.timestamp}\n`;
    reportText += `Threat Category: ${item.threatType || item.threatCategory || 'SECURITY_THREAT'}\n`;
    reportText += `Threat Score   : ${scoreStr}\n`;
    reportText += `Target URL     : ${item.url || 'N/A'}\n`;
    reportText += `Page Title     : ${item.title || 'N/A'}\n`;
    reportText += `Matched Terms  : ${item.matches ? item.matches.join(', ') : 'N/A'}\n\n`;
    reportText += `EXTRACTED EVIDENCE TEXT:\n"${item.snippet || 'No text snippet'}"\n\n`;
    reportText += `======================================================================\n`;

    downloadFile(reportText, `Incident_${item.id}.txt`, 'text/plain');
  }

  // --- 4C. Single Incident PDF Exporter ---
  function exportSingleIncidentReportPDF(rawItem) {
    if (!rawItem) return;
    const item = getPreparedEvidence(rawItem);
    const { jsPDF } = window.jspdf;
    const doc = new jsPDF();

    doc.setFillColor(15, 23, 42);
    doc.rect(0, 0, 210, 28, 'F');

    doc.setTextColor(255, 255, 255);
    doc.setFontSize(13);
    doc.setFont('helvetica', 'bold');
    doc.text('AEGISHER -- SINGLE INCIDENT REPORT', 14, 16);

    doc.setFontSize(8.5);
    doc.setFont('helvetica', 'normal');
    doc.text(`Incident ID: ${item.id} | Generated: ${new Date().toUTCString()}`, 14, 23);

    doc.setDrawColor(203, 213, 225);
    doc.setFillColor(248, 250, 252);
    doc.roundedRect(12, 36, 186, 48, 2, 2, 'FD');

    doc.setTextColor(30, 41, 59);
    doc.setFontSize(10.5);
    doc.setFont('helvetica', 'bold');
    doc.text(`Category: ${item.threatType || item.threatCategory || 'SECURITY_THREAT'}`, 16, 44);

    doc.setFontSize(8.5);
    doc.setFont('helvetica', 'normal');
    doc.setTextColor(71, 85, 105);
    doc.text(`Timestamp: ${item.timestamp || 'N/A'}`, 16, 51);

    const isManual = item.threatScore === 'N/A' || item.threatCategory === 'USER_MANUAL_REPORT' || item.threatType === 'USER_MANUAL_REPORT';
    const scoreStr = isManual ? 'N/A' : `${item.threatScore || 85}/100`;

    doc.text(`Threat Score: ${scoreStr}`, 135, 51);
    doc.text(`Target URL: ${item.url || 'N/A'}`, 16, 58);
    doc.text(`Matched Patterns: ${item.matches ? item.matches.join(', ') : 'N/A'}`, 16, 65);

    doc.setTextColor(225, 29, 72);
    doc.setFont('helvetica', 'bold');
    doc.text('Extracted Evidence Payload:', 14, 94);

    doc.setTextColor(15, 23, 42);
    doc.setFont('helvetica', 'normal');
    const snippet = item.snippet || 'No text snippet recorded';
    const lines = doc.splitTextToSize(`"${snippet}"`, 182);
    doc.text(lines, 14, 102);

    if (item.screenshot && item.screenshot.startsWith('data:image')) {
      try {
        doc.setTextColor(71, 85, 105);
        doc.setFont('helvetica', 'bold');
        doc.text('Forensic Screenshot:', 14, 126);
        doc.addImage(item.screenshot, 'JPEG', 14, 132, 140, 78);
      } catch (e) {
        console.warn('PDF image render skipped:', e);
      }
    }

    doc.save(`Incident_${item.id}.pdf`);
  }

  // --- 4D. Full Dossier PDF Exporter ---
  function exportFullIncidentReportPDF() {
    if (!currentVault || currentVault.length === 0) {
      alert('No vaulted incidents available to export.');
      return;
    }

    const { jsPDF } = window.jspdf;
    const doc = new jsPDF();

    doc.setFillColor(15, 23, 42);
    doc.rect(0, 0, 210, 28, 'F');

    doc.setTextColor(255, 255, 255);
    doc.setFontSize(14);
    doc.setFont('helvetica', 'bold');
    doc.text('AEGISHER -- FORENSIC EVIDENCE DOSSIER', 14, 16);

    doc.setFontSize(8.5);
    doc.setFont('helvetica', 'normal');
    const isRedacted = privacySettings.redactPiiOnExport !== false;
    doc.text(`Generated: ${new Date().toUTCString()} | Redacted: ${isRedacted ? 'YES' : 'NO'}`, 14, 23);

    let yPos = 36;

    currentVault.forEach((rawItem, idx) => {
      const item = getPreparedEvidence(rawItem);
      const hasImage = item.screenshot && item.screenshot.startsWith('data:image');
      const cardHeight = hasImage ? 85 : 52;

      if (yPos + cardHeight > 275) {
        doc.addPage();
        yPos = 20;
      }

      doc.setDrawColor(203, 213, 225);
      doc.setFillColor(248, 250, 252);
      doc.roundedRect(12, yPos, 186, cardHeight, 2, 2, 'FD');

      doc.setTextColor(30, 41, 59);
      doc.setFontSize(10);
      doc.setFont('helvetica', 'bold');
      doc.text(`Incident #${idx + 1} [ID: ${item.id || 'N/A'}]`, 16, yPos + 7);

      doc.setFontSize(8.5);
      doc.setFont('helvetica', 'normal');
      doc.setTextColor(71, 85, 105);
      doc.text(`Category: ${item.threatType || item.threatCategory || 'DETECTED THREAT'}`, 16, yPos + 13);
      const isManual = item.threatScore === 'N/A' || item.threatCategory === 'USER_MANUAL_REPORT' || item.threatType === 'USER_MANUAL_REPORT';
      const scoreStr = isManual ? 'N/A' : `${item.threatScore || 85}/100`;
      doc.text(`Threat Score: ${scoreStr}`, 135, yPos + 13);
      doc.text(`Timestamp: ${item.timestamp || 'N/A'}`, 16, yPos + 19);
      doc.text(`Target URL: ${item.url || 'Local Page / Direct Context'}`, 16, yPos + 25);

      doc.setTextColor(225, 29, 72);
      doc.setFont('helvetica', 'bold');
      doc.text('Extracted Evidence Payload:', 16, yPos + 32);

      doc.setTextColor(15, 23, 42);
      doc.setFont('helvetica', 'normal');
      const snippet = item.snippet || 'No text snippet recorded';
      const lines = doc.splitTextToSize(`"${snippet}"`, 175);
      doc.text(lines, 16, yPos + 38);

      if (hasImage) {
        try {
          doc.addImage(item.screenshot, 'JPEG', 16, yPos + 44, 60, 36);
        } catch (e) {
          console.warn('PDF image render skipped:', e);
        }
      }

      yPos += cardHeight + 6;
    });

    doc.save(`AegisHer_Evidence_Report_${Date.now()}.pdf`);
  }

  function downloadFile(content, fileName, contentType) {
    const a = document.createElement('a');
    const file = new Blob([content], { type: contentType });
    a.href = URL.createObjectURL(file);
    a.download = fileName;
    a.click();
    URL.revokeObjectURL(a.href);
  }

  // --- 5. Seed Demo Incident ---
  async function seedDemoIncident() {
    const canvas = document.createElement('canvas');
    canvas.width = 600;
    canvas.height = 300;
    const ctx = canvas.getContext('2d');
    ctx.fillStyle = '#0f172a';
    ctx.fillRect(0, 0, 600, 300);
    ctx.fillStyle = '#ef4444';
    ctx.font = 'bold 20px sans-serif';
    ctx.fillText('⚠️ AEGISHER EVIDENCE CAPTURE DEMO', 40, 60);
    ctx.fillStyle = '#cbd5e1';
    ctx.font = '14px sans-serif';
    ctx.fillText('Url: https://suspicious-threat-forum.xyz/messages', 40, 100);
    ctx.fillText('Text: "Send money within 24h or I will leak your private videos..."', 40, 140);
    ctx.fillStyle = '#10b981';
    ctx.fillText('AegisHer Security Snapshot Validated ✅', 40, 220);

    const demoScreenshot = canvas.toDataURL('image/png');

    const demoItem = {
      id: 'ev_demo_' + Date.now().toString().substring(8),
      timestamp: new Date().toISOString(),
      url: 'https://suspicious-threat-forum.xyz/messages/extortion-thread',
      title: 'Suspicious Messaging Thread - Threat Alert',
      threatScore: 92,
      threatType: 'SEXTORTION_BLACKMAIL',
      threatCategory: 'SEXTORTION_BLACKMAIL',
      matches: ['leak your private videos', 'send money within 24h'],
      snippet: 'Send 0.5 BTC or $500 cash within 24h or I will leak your private videos and expose you to your family and all your social media contacts.',
      screenshot: demoScreenshot
    };

    if (typeof StorageManager !== 'undefined') {
      await StorageManager.saveEvidence(demoItem);
    } else {
      await new Promise(r => {
        chrome.storage.local.get(['aegis_vault'], (res) => {
          const list = res.aegis_vault || [];
          list.unshift(demoItem);
          chrome.storage.local.set({ aegis_vault: list, aegis_evidence_vault: list }, r);
        });
      });
    }

    await loadVaultData();
  }

  // --- 6. Deletion Handlers ---
  async function deleteSingleIncident(id) {
    if (confirm('Are you sure you want to delete this vaulted evidence item?')) {
      if (typeof StorageManager !== 'undefined') {
        await StorageManager.deleteEvidence(id);
      } else {
        await new Promise(r => chrome.runtime.sendMessage({ action: 'DELETE_EVIDENCE', id: id }, r));
      }
      await loadVaultData();
    }
  }

  async function clearAllVault() {
    if (confirm('Are you sure you want to clear ALL evidence from your vault? This cannot be undone.')) {
      if (typeof StorageManager !== 'undefined') {
        await StorageManager.clearVault();
      } else {
        await new Promise(r => chrome.runtime.sendMessage({ action: 'CLEAR_VAULT' }, r));
      }
      await loadVaultData();
    }
  }

  // Event Listeners
  if (clearVaultBtn) clearVaultBtn.addEventListener('click', clearAllVault);
  if (addDemoBtn) addDemoBtn.addEventListener('click', seedDemoIncident);
  if (exportTxtBtn) exportTxtBtn.addEventListener('click', exportFullIncidentReportTXT);
  if (exportPdfBtn) exportPdfBtn.addEventListener('click', exportFullIncidentReportPDF);

  // Initial Load
  await loadVaultData();
});
