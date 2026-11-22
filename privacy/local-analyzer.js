/**
 * AegisHer Local Privacy Analyzer
 * Reuses existing Naive Bayes classifier + threat_model.json + regex/contextual rules.
 * Runs 100% locally and offline without external API dependencies.
 */

(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory();
  } else {
    root.LocalAnalyzer = factory();
  }
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  const THREAT_CATEGORIES = [
    'SAFE',
    'SEXTORTION_BLACKMAIL',
    'CYBERSTALKING_DOXXING',
    'VIOLENT_THREAT',
    'GENDER_BASED_HARASSMENT',
    'COERCION_MANIPULATION',
    'PHISHING_FRAUD'
  ];

  const IGNORED_UI_WORDS = new Set([
    'code', 'upload', 'decode', 'chat', 'project', 'help', 'cipher', 'decoder'
  ]);

  const THREAT_PATTERNS = [
    {
      category: 'SEXTORTION_BLACKMAIL',
      weight: 95,
      regex: /\b(send|give|upload)\b\s+.*\b(nudes|nude|private\s+photos|explicit\s+pictures|intimate\s+videos|naked\s+pics)\b.*\b(or|else|will|expose|leak|publish|share)\b/i
    },
    {
      category: 'SEXTORTION_BLACKMAIL',
      weight: 95,
      regex: /\b(leak|publish|upload|spread|share|post)\b\s+.*\b(photos|videos|pictures|nudes|recordings|tape|webcam|private\s+content)\b\s+.*\b(or|unless|pay|money|bitcoin|btc)\b/i
    },
    {
      category: 'SEXTORTION_BLACKMAIL',
      weight: 95,
      regex: /\b(recorded|captured|hacked|taped)\b\s+.*\b(webcam|screen|camera|private\s+moments)\b.*\b(send|pay|leak|expose)\b/i
    },
    {
      category: 'VIOLENT_THREAT',
      weight: 95,
      regex: /\bi\s+(will|am\s+going\s+to)\s+(kill|murder|hunt\s+down|shoot|stab|choke|beat\s+up|harm)\s+you\b/i
    },
    {
      category: 'VIOLENT_THREAT',
      weight: 90,
      regex: /\byou\s+deserve\s+to\s+die\b|\bburn\s+in\s+hell\b|\bend\s+your\s+life\b/i
    },
    {
      category: 'CYBERSTALKING_DOXXING',
      weight: 90,
      regex: /\bi\s+know\s+where\s+you\s+(live|stay|sleep|work|study)\b|\bwatching\s+your\s+house\b|\bstalking\s+you\b/i
    },
    {
      category: 'CYBERSTALKING_DOXXING',
      weight: 90,
      regex: /\b(tracking|monitoring)\s+your\s+(gps|real-time\s+location|ip|device|phone)\b|\bposting\s+your\s+(home\s+address|phone\s+number|ssn)\b/i
    },
    {
      category: 'GENDER_BASED_HARASSMENT',
      weight: 90,
      regex: /\bworthless\s+because\s+you\s+are\s+a\s+woman\b|\b(slut|whore|bitch)\s+(deserves|needs\s+to\s+be|should\s+be)\b|\bwomen\s+should\s+know\s+their\s+place\b/i
    },
    {
      category: 'COERCION_MANIPULATION',
      weight: 85,
      regex: /\bdo\s+(what\s+i\s+say|as\s+you\s+are\s+told)\s+or\s+(else|face\s+the\s+consequences)\b|\bno\s+one\s+will\s+believe\s+you\b|\bif\s+you\s+tell\s+anyone\s+i\s+will\b/i
    },
    {
      category: 'PHISHING_FRAUD',
      weight: 90,
      regex: /\b(give|share|send|provide)\s+(your\s+)?(otp|verification\s+code|one-time\s+password|2fa\s+code)\s+(immediately|now|to\s+unlock)\b|\baccount\s+(has\s+been\s+suspended|will\s+be\s+terminated).*(click\s+here|verify\s+now)\b/i
    }
  ];

  let loadedModel = null;
  let modelLoadingPromise = null;

  async function loadThreatModel() {
    if (loadedModel) return loadedModel;
    if (modelLoadingPromise) return modelLoadingPromise;

    modelLoadingPromise = (async () => {
      let modelUrl = '';
      if (typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.getURL) {
        modelUrl = chrome.runtime.getURL('threat_model.json');
      } else {
        modelUrl = './threat_model.json';
      }

      try {
        const response = await fetch(modelUrl);
        if (!response.ok) {
          throw new Error(`HTTP ${response.status} ${response.statusText} loading threat_model.json`);
        }
        const data = await response.json();
        if (!data || !data.classes || !data.priors || !data.likelihoods) {
          throw new Error('threat_model.json structure invalid: missing classes, priors, or likelihoods');
        }
        loadedModel = data;
        return loadedModel;
      } catch (err) {
        loadedModel = null;
        console.error('[AegisHer LocalAnalyzer] Critical: Failed to load threat_model.json:', err);
        throw new Error(`[AegisHer LocalAnalyzer] Model Load Failure: ${err.message}`);
      } finally {
        modelLoadingPromise = null;
      }
    })();

    return modelLoadingPromise;
  }

  function isModelLoaded() {
    return loadedModel !== null;
  }

  function tokenizeText(text) {
    if (!text || typeof text !== 'string') return [];
    return text.toLowerCase().match(/\b\w+\b/g) || [];
  }

  function predictNaiveBayes(tokens) {
    if (!loadedModel) {
      throw new Error('[AegisHer LocalAnalyzer] Cannot predict: threat_model.json is not loaded.');
    }
    if (!tokens || tokens.length === 0) {
      return { bestClass: 'SAFE', maxScore: 0, scoresByClass: {}, threatMargin: 0 };
    }

    let bestClass = 'SAFE';
    let maxScore = -Infinity;
    const scoresByClass = {};

    loadedModel.classes.forEach(cls => {
      let score = loadedModel.priors[cls] !== undefined ? loadedModel.priors[cls] : 0;
      tokens.forEach(token => {
        if (loadedModel.likelihoods[cls] && loadedModel.likelihoods[cls][token] !== undefined) {
          score += loadedModel.likelihoods[cls][token];
        }
      });
      scoresByClass[cls] = score;
      if (score > maxScore) {
        maxScore = score;
        bestClass = cls;
      }
    });

    const safeScore = scoresByClass['SAFE'] !== undefined ? scoresByClass['SAFE'] : -Infinity;
    const threatMargin = maxScore - safeScore;

    if (bestClass !== 'SAFE' && threatMargin < 0.5) {
      bestClass = 'SAFE';
    }

    return { bestClass, maxScore, scoresByClass, threatMargin };
  }

  function analyzeTextLocally(text) {
    if (!text || typeof text !== 'string') {
      return { score: 0, category: 'SAFE', matches: [], snippet: '', details: 'Empty text' };
    }

    const trimmed = text.trim();
    if (trimmed.length < 8) {
      return { score: 0, category: 'SAFE', matches: [], snippet: trimmed, details: 'Text too short' };
    }

    // 1. Contextual regex check
    for (const pattern of THREAT_PATTERNS) {
      const match = trimmed.match(pattern.regex);
      if (match) {
        return {
          score: pattern.weight,
          category: pattern.category,
          matches: [match[0]],
          snippet: trimmed.substring(0, 300),
          method: 'REGEX_CONTEXT'
        };
      }
    }

    // 2. Naive Bayes classification if model is loaded
    if (loadedModel) {
      const tokens = tokenizeText(trimmed).filter(t => !IGNORED_UI_WORDS.has(t));
      const prediction = predictNaiveBayes(tokens);

      if (prediction && prediction.bestClass !== 'SAFE' && prediction.threatMargin >= 1.5) {
        const category = prediction.bestClass;
        const modelWeight = loadedModel.threatWeights ? (loadedModel.threatWeights[category] || 85) : 85;
        if (modelWeight >= 80) {
          return {
            score: modelWeight,
            category: category,
            matches: [`Bayesian Context Match: ${category} (margin: ${prediction.threatMargin.toFixed(2)})`],
            snippet: trimmed.substring(0, 300),
            method: 'NAIVE_BAYES'
          };
        }
      }
    }

    return {
      score: 0,
      category: 'SAFE',
      matches: [],
      snippet: trimmed.substring(0, 100),
      method: 'NONE'
    };
  }

  function calculateUrlRiskScore(urlString) {
    let score = 0;
    const factors = [];

    try {
      const urlObj = new URL(urlString);
      const hostname = urlObj.hostname.toLowerCase();
      const fullUrl = urlString.toLowerCase();

      // 1. Raw IP address hostname
      const ipRegex = /^(\d{1,3}\.){3}\d{1,3}$/;
      if (ipRegex.test(hostname)) {
        score += 40;
        factors.push('Host uses raw IP address instead of domain name (+40)');
      }

      // 2. Suspicious High-Risk TLDs
      const highRiskTLDs = ['.xyz', '.top', '.phishing', '.cc', '.ru', '.work', '.click', '.tk', '.ml', '.ga', '.cf', '.gq', '.biz', '.info', '.zip', '.mov', '.country', '.kim'];
      if (highRiskTLDs.some(tld => hostname.endsWith(tld))) {
        score += 30;
        factors.push('Domain uses high-risk top-level domain (+30)');
      }

      // 3. Deceptive or Sensitive Keywords in URL
      const threatKeywords = ['login', 'verify', 'account', 'security', 'update', 'banking', 'paypal', 'crypto', 'wallet', 'claim', 'nude', 'leak', 'threat', 'ransom', 'blackmail', 'extort', 'passcode', 'credential'];
      const matchedKeywords = threatKeywords.filter(kw => fullUrl.includes(kw));
      if (matchedKeywords.length > 0) {
        const kwScore = Math.min(30, matchedKeywords.length * 15);
        score += kwScore;
        factors.push(`Contains suspicious security/threat keywords: [${matchedKeywords.join(', ')}] (+${kwScore})`);
      }

      // 4. Excessive Subdomains
      const domainParts = hostname.split('.');
      if (domainParts.length > 3) {
        score += 15;
        factors.push('Excessive subdomain depth indicating potential spoofing (+15)');
      }

      // 5. Insecure HTTP connection
      if (urlObj.protocol === 'http:' && matchedKeywords.length > 0) {
        score += 20;
        factors.push('Insecure HTTP connection for login/sensitive parameters (+20)');
      }

      // 6. Excessively long URL
      if (fullUrl.length > 130) {
        score += 10;
        factors.push('Excessively long URL with possible obfuscation (+10)');
      }
    } catch (e) {
      score += 50;
      factors.push('Malformed or unparseable URL (+50)');
    }

    score = Math.min(100, Math.max(0, score));

    let riskLevel = 'LOW';
    if (score >= 75) riskLevel = 'CRITICAL';
    else if (score >= 60) riskLevel = 'HIGH';
    else if (score >= 35) riskLevel = 'MEDIUM';

    return { score, riskLevel, factors };
  }

  return {
    THREAT_CATEGORIES,
    loadThreatModel,
    isModelLoaded,
    tokenizeText,
    predictNaiveBayes,
    analyzeTextLocally,
    calculateUrlRiskScore
  };
});
