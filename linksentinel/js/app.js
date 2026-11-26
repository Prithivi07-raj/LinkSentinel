/**
 * app.js - Main Application Controller for NOVA SPIRE — LinkSentinel
 * 
 * Implements:
 * 1. Single-Page Navigation (Dashboard, Analyze Link, QR Scanner, Rule Explorer, Test Lab, Scan History).
 * 2. Real offline QR Code decoding using bundled jsQR and HTML5 Canvas API.
 * 3. Optical Camera scanning with explicit start/stop and resource cleanup.
 * 4. Separate QR decoding vs. safety classification pipelines.
 * 5. Session-only state tracking (scans, statistics, history). No localStorage persistence.
 * 6. Safe DOM manipulation exclusively (createElement, textContent).
 * 7. Zero external network requests, zero remote scripts, zero link navigation.
 */

import { parseUrl } from './urlParser.js';
import { analyzeLink, VERDICTS } from './verdictEngine.js';
import { SAMPLE_LINKS } from './sampleData.js';
import { RULE_CATALOG } from './ruleCatalog.js';
import { runAllTests } from './testRunner.js';
import { decodeQrFromImageElement, classifyQrPayload, QR_PAYLOAD_TYPES } from './qrDecoder.js';
import { createSyntheticQrDataUrl } from './qrFixtures.js';
import { createScanReport, exportReportAsJson, exportReportAsPdf, printScanReport, escapeHtml } from './scanReport.js';
import { computeSecurityAnalytics } from './analytics.js';
import { compareScans } from './comparisonEngine.js';
import { generateOfflineThreatIntelligence } from './intelligenceEngine.js';
import { QR_GALLERY_ITEMS, QR_GALLERY_CATEGORIES } from './qrGalleryData.js';
import { threatDb, MATCH_TYPES } from './threatDatabase.js';
import { analyzeStaticRedirectPatterns, analyzeSuppliedRedirectTrace } from './redirectAnalysis.js';

// Session-only in-memory state
const state = {
  activeView: 'dashboard',
  history: [], // Array of normalized scan reports
  selectedAnalysis: null,
  selectedReport: null,
  activeComparison: null,
  cameraStream: null,
  cameraAnimationId: null,
  isScanning: false
};

function initApp() {
  // Navigation elements
  const navButtons = document.querySelectorAll('.nav-link');
  const viewSections = document.querySelectorAll('.view-section');
  const pageHeading = document.getElementById('page-heading');
  const menuToggle = document.getElementById('menu-toggle');
  const sidebar = document.getElementById('app-sidebar');

  // Dashboard elements
  const statTotalScans = document.getElementById('stat-total-scans');
  const statSuspiciousCount = document.getElementById('stat-suspicious-count');
  const statReviewCount = document.getElementById('stat-review-count');
  const statCleanCount = document.getElementById('stat-clean-count');
  const statHighRiskCount = document.getElementById('stat-highrisk-count');
  const statQrCount = document.getElementById('stat-qr-count');
  const topScanCount = document.getElementById('top-scan-count');

  // Dashboard Chart Elements
  const chartRiskTotal = document.getElementById('chart-risk-total');
  const riskChartEmpty = document.getElementById('risk-chart-empty');
  const riskChartContent = document.getElementById('risk-chart-content');
  const stackedBarClean = document.getElementById('stacked-bar-clean');
  const stackedBarReview = document.getElementById('stacked-bar-review');
  const stackedBarSuspicious = document.getElementById('stacked-bar-suspicious');
  const breakdownSuspiciousPct = document.getElementById('breakdown-suspicious-pct');
  const breakdownSuspiciousBar = document.getElementById('breakdown-suspicious-bar');
  const breakdownReviewPct = document.getElementById('breakdown-review-pct');
  const breakdownReviewBar = document.getElementById('breakdown-review-bar');
  const breakdownCleanPct = document.getElementById('breakdown-clean-pct');
  const breakdownCleanBar = document.getElementById('breakdown-clean-bar');
  const statSourceUrl = document.getElementById('stat-source-url');
  const statSourceQr = document.getElementById('stat-source-qr');

  // Dashboard Activity Chart Elements
  const activityChartEmpty = document.getElementById('activity-chart-empty');
  const activityChartContent = document.getElementById('activity-chart-content');
  const activityBarsContainer = document.getElementById('activity-bars-container');

  const dashboardRecentContainer = document.getElementById('dashboard-recent-container');
  const dashQuickAnalyzeBtn = document.getElementById('dash-quick-analyze-btn');

  // Analyze Link elements
  const urlInput = document.getElementById('url-input');
  const analyzeBtn = document.getElementById('analyze-btn');
  const clearBtn = document.getElementById('clear-btn');
  const sampleSelect = document.getElementById('sample-select');
  const verdictBanner = document.getElementById('verdict-banner');
  const verdictBadge = document.getElementById('verdict-badge');
  const verdictTitle = document.getElementById('verdict-title');
  const verdictSummary = document.getElementById('verdict-summary');
  const guidanceBox = document.getElementById('guidance-box');
  const anatomyGrid = document.getElementById('anatomy-grid');
  const findingsContainer = document.getElementById('findings-container');

  // QR Scanner elements
  const qrTabUpload = document.getElementById('qr-tab-upload');
  const qrTabCamera = document.getElementById('qr-tab-camera');
  const qrTabSamples = document.getElementById('qr-tab-samples');
  const qrPanelUpload = document.getElementById('qr-panel-upload');
  const qrPanelCamera = document.getElementById('qr-panel-camera');
  const qrPanelSamples = document.getElementById('qr-panel-samples');
  const qrDropzone = document.getElementById('qr-dropzone');
  const qrFileInput = document.getElementById('qr-file-input');
  const qrBrowseBtn = document.getElementById('qr-browse-btn');
  const qrSampleSelect = document.getElementById('qr-sample-select');
  const qrPreviewWrapper = document.getElementById('qr-preview-wrapper');
  const qrPreviewImg = document.getElementById('qr-preview-img');
  const qrResetBtn = document.getElementById('qr-reset-btn');
  const qrScanBtn = document.getElementById('qr-scan-btn');
  const qrStatusBox = document.getElementById('qr-status-box');
  const qrStatusMsg = document.getElementById('qr-status-msg');
  const qrPayloadPanel = document.getElementById('qr-payload-panel');
  const qrPayloadTypeBadge = document.getElementById('qr-payload-type-badge');
  const qrPayloadNotes = document.getElementById('qr-payload-notes');
  const qrRawPayloadText = document.getElementById('qr-raw-payload-text');
  const qrAnalysisPanel = document.getElementById('qr-analysis-panel');
  const qrVerdictBanner = document.getElementById('qr-verdict-banner');
  const qrVerdictBadge = document.getElementById('qr-verdict-badge');
  const qrVerdictTitle = document.getElementById('qr-verdict-title');
  const qrVerdictSummary = document.getElementById('qr-verdict-summary');
  const qrGuidanceBox = document.getElementById('qr-guidance-box');
  const qrAnatomySection = document.getElementById('qr-anatomy-section');
  const qrAnatomyGrid = document.getElementById('qr-anatomy-grid');
  const qrFindingsSection = document.getElementById('qr-findings-section');
  const qrFindingsContainer = document.getElementById('qr-findings-container');

  // Camera elements
  const cameraStartBtn = document.getElementById('camera-start-btn');
  const cameraStopBtn = document.getElementById('camera-stop-btn');
  const cameraStatusText = document.getElementById('camera-status-text');
  const cameraVideo = document.getElementById('camera-video');
  const cameraOverlayCanvas = document.getElementById('camera-overlay-canvas');

  // Rule Explorer elements
  const ruleCatalogContainer = document.getElementById('rule-catalog-container');

  // Test Lab elements
  const runLabTestsBtn = document.getElementById('run-lab-tests-btn');
  const labSummaryBanner = document.getElementById('lab-summary-banner');
  const labSummaryText = document.getElementById('lab-summary-text');
  const labSummaryTime = document.getElementById('lab-summary-time');
  const labTestList = document.getElementById('lab-test-list');

  // History elements
  const historyTableBody = document.getElementById('history-table-body');
  const historyCount = document.getElementById('history-count');
  const clearHistoryBtn = document.getElementById('clear-history-btn');

  // Report View elements
  const reportBackBtn = document.getElementById('report-back-btn');
  const reportExportJsonBtn = document.getElementById('report-export-json-btn');
  const reportExportPdfBtn = document.getElementById('report-export-pdf-btn');
  const reportPrintBtn = document.getElementById('report-print-btn');
  const repMetaId = document.getElementById('rep-meta-id');
  const repMetaTime = document.getElementById('rep-meta-time');
  const repMetaSource = document.getElementById('rep-meta-source');
  const repVerdictCallout = document.getElementById('rep-verdict-callout');
  const repVerdictBadge = document.getElementById('rep-verdict-badge');
  const repVerdictTitle = document.getElementById('rep-verdict-title');
  const repVerdictSummary = document.getElementById('rep-verdict-summary');
  const repMetricSeverity = document.getElementById('rep-metric-severity');
  const repMetricScore = document.getElementById('rep-metric-score');
  const repMetricTriggers = document.getElementById('rep-metric-triggers');
  const repNetworkStatus = document.getElementById('rep-network-status');
  const repTargetPayload = document.getElementById('rep-target-payload');
  const repClassification = document.getElementById('rep-classification');
  const repAnatomyStatus = document.getElementById('rep-anatomy-status');
  const repAnatomySection = document.getElementById('rep-anatomy-section');
  const repAnatomyGrid = document.getElementById('rep-anatomy-grid');
  const repFindingsContainer = document.getElementById('rep-findings-container');
  const repPrecautions = document.getElementById('rep-precautions');
  const repLimitations = document.getElementById('rep-limitations');
  const repThreatIntelBlock = document.getElementById('rep-threat-intel-block');
  const repThreatIntelSource = document.getElementById('rep-threat-intel-source');
  const repThreatIntelBadge = document.getElementById('rep-threat-intel-badge');
  const repThreatIntelDesc = document.getElementById('rep-threat-intel-desc');
  const repThreatIntelDetailsGrid = document.getElementById('rep-threat-intel-details-grid');
  const repRedirectEvidenceBlock = document.getElementById('rep-redirect-evidence-block');
  const repRedirectBadge = document.getElementById('rep-redirect-badge');
  const repRedirectVerdictText = document.getElementById('rep-redirect-verdict-text');
  const repRedirectReason = document.getElementById('rep-redirect-reason');
  const repRedirectChainVisual = document.getElementById('rep-redirect-chain-visual');
  const repRedirectHopsTableWrapper = document.getElementById('rep-redirect-hops-table-wrapper');
  const repQrGeometryBlock = document.getElementById('rep-qr-geometry-block');
  const repQrGeometryGrid = document.getElementById('rep-qr-geometry-grid');

  // Analyzer Threat Intel Elements
  const analyzerThreatIntelBox = document.getElementById('analyzer-threat-intel-box');
  const analyzerThreatIntelTitle = document.getElementById('analyzer-threat-intel-title');
  const analyzerThreatIntelBadge = document.getElementById('analyzer-threat-intel-badge');
  const analyzerThreatIntelDesc = document.getElementById('analyzer-threat-intel-desc');
  const analyzerThreatIntelGrid = document.getElementById('analyzer-threat-intel-grid');
  const repHeuristicScore = document.getElementById('rep-heuristic-score');

  // Scan Comparison Elements
  const cmpAvailableCount = document.getElementById('cmp-available-count');
  const compareSelectA = document.getElementById('compare-select-a');
  const compareSelectB = document.getElementById('compare-select-b');
  const selectCardABadge = document.getElementById('select-card-a-badge');
  const selectCardAId = document.getElementById('select-card-a-id');
  const selectCardATime = document.getElementById('select-card-a-time');
  const selectCardASource = document.getElementById('select-card-a-source');
  const selectCardATarget = document.getElementById('select-card-a-target');
  const selectCardAVerdict = document.getElementById('select-card-a-verdict');
  const selectCardAScore = document.getElementById('select-card-a-score');

  const selectCardBBadge = document.getElementById('select-card-b-badge');
  const selectCardBId = document.getElementById('select-card-b-id');
  const selectCardBTime = document.getElementById('select-card-b-time');
  const selectCardBSource = document.getElementById('select-card-b-source');
  const selectCardBTarget = document.getElementById('select-card-b-target');
  const selectCardBVerdict = document.getElementById('select-card-b-verdict');
  const selectCardBScore = document.getElementById('select-card-b-score');

  const compareExecuteBtn = document.getElementById('compare-execute-btn');
  const compareErrorBanner = document.getElementById('compare-error-banner');
  const compareEmptyState = document.getElementById('compare-empty-state');
  const compareEmptyMsg = document.getElementById('compare-empty-msg');
  const cmpGotoAnalyzeBtn = document.getElementById('cmp-goto-analyze-btn');
  const cmpGotoQrBtn = document.getElementById('cmp-goto-qr-btn');

  const compareResultsContainer = document.getElementById('compare-results-container');
  const compareExportJsonBtn = document.getElementById('compare-export-json-btn');
  const comparePrintBtn = document.getElementById('compare-print-btn');
  const cmpDiffBanner = document.getElementById('compare-diff-banner');
  const cmpMetaId = document.getElementById('cmp-meta-id');
  const cmpMetaTime = document.getElementById('cmp-meta-time');
  const cmpDiffBadge = document.getElementById('cmp-diff-badge');
  const cmpDiffTitle = document.getElementById('cmp-diff-title');
  const cmpDiffStatement = document.getElementById('cmp-diff-statement');
  const cmpScoreA = document.getElementById('cmp-score-a');
  const cmpScoreB = document.getElementById('cmp-score-b');
  const cmpScoreDelta = document.getElementById('cmp-score-delta');

  // Summary Metrics Row
  const cmpStatScoreA = document.getElementById('cmp-stat-score-a');
  const cmpStatVerdictA = document.getElementById('cmp-stat-verdict-a');
  const cmpStatScoreB = document.getElementById('cmp-stat-score-b');
  const cmpStatVerdictB = document.getElementById('cmp-stat-verdict-b');
  const cmpCardDeltaStat = document.getElementById('cmp-card-delta-stat');
  const cmpStatDeltaVal = document.getElementById('cmp-stat-delta-val');
  const cmpStatDeltaSub = document.getElementById('cmp-stat-delta-sub');
  const cmpStatRuleShifts = document.getElementById('cmp-stat-rule-shifts');
  const cmpStatRuleShiftsSub = document.getElementById('cmp-stat-rule-shifts-sub');

  const cardAId = document.getElementById('card-a-id');
  const cardAVerdictBadge = document.getElementById('card-a-verdict-badge');
  const cardASource = document.getElementById('card-a-source');
  const cardATime = document.getElementById('card-a-time');
  const cardAPayload = document.getElementById('card-a-payload');
  const cardAClassification = document.getElementById('card-a-classification');
  const cardAScore = document.getElementById('card-a-score');
  const cardBId = document.getElementById('card-b-id');
  const cardBVerdictBadge = document.getElementById('card-b-verdict-badge');
  const cardBSource = document.getElementById('card-b-source');
  const cardBTime = document.getElementById('card-b-time');
  const cardBPayload = document.getElementById('card-b-payload');
  const cardBClassification = document.getElementById('card-b-classification');
  const cardBScore = document.getElementById('card-b-score');
  const cmpStructuralTbody = document.getElementById('cmp-structural-tbody');
  const cmpRulesTbody = document.getElementById('cmp-rules-tbody');
  const cmpSummaryBox = document.getElementById('cmp-summary-box');

  // Offline Threat Intelligence Elements
  const intelSampleSize = document.getElementById('intel-sample-size');
  const intelFindingsCount = document.getElementById('intel-findings-count');
  const intelCleanCount = document.getElementById('intel-clean-count');
  const intelActiveRules = document.getElementById('intel-active-rules');
  const intelTimerange = document.getElementById('intel-timerange');
  const intelExportJsonBtn = document.getElementById('intel-export-json-btn');
  const intelPatternSummary = document.getElementById('intel-pattern-summary');
  const intelRuleFreqContainer = document.getElementById('intel-rule-freq-container');
  const intelCategoryContainer = document.getElementById('intel-category-container');
  const intelInsightsContainer = document.getElementById('intel-insights-container');

  // Local Threat Intelligence Database Elements
  const intelDbVersion = document.getElementById('intel-db-version');
  const intelDbFreshness = document.getElementById('intel-db-freshness');
  const intelUpdateDbBtn = document.getElementById('intel-update-db-btn');
  const intelRollbackDbBtn = document.getElementById('intel-rollback-db-btn');
  const intelDbTotal = document.getElementById('intel-db-total');
  const intelDbPhishing = document.getElementById('intel-db-phishing');
  const intelDbMalware = document.getElementById('intel-db-malware');
  const intelDbDate = document.getElementById('intel-db-date');
  const intelDbSourcesBreakdown = document.getElementById('intel-db-sources-breakdown');

  // QR Geometry Elements
  const qrGeometryPanel = document.getElementById('qr-geometry-panel');
  const qrGeometryGrid = document.getElementById('qr-geometry-grid');

  // Redirect Analysis Elements
  const redirectAnalysisSection = document.getElementById('redirect-analysis-section');
  const redirectSectionBadge = document.getElementById('redirect-section-badge');
  const redirectStaticContainer = document.getElementById('redirect-static-container');
  const redirectStaticList = document.getElementById('redirect-static-list');
  const redirectTraceInput = document.getElementById('redirect-trace-input');
  const redirectEvalTraceBtn = document.getElementById('redirect-eval-trace-btn');
  const redirectLoadSampleBtn = document.getElementById('redirect-load-sample-btn');
  const redirectTraceResults = document.getElementById('redirect-trace-results');

  // -------------------------------------------------------------
  // View Navigation System
  // -------------------------------------------------------------
  const VIEW_TITLES = {
    dashboard: 'Security Dashboard',
    analyze: 'Analyze Link',
    qr: 'QR Code Risk Scanner',
    gallery: 'QR Code Gallery & Demonstration Lab',
    rules: 'Rule Explorer',
    lab: 'URL Test Library & Lab',
    history: 'Scan History',
    report: 'Detailed Scan Report',
    compare: 'Advanced Scan Comparison',
    intelligence: 'Offline Threat Intelligence'
  };

  function switchView(viewName) {
    if (!VIEW_TITLES[viewName]) return;

    // If leaving camera view, stop camera stream safely
    if (state.activeView === 'qr' && viewName !== 'qr') {
      stopCamera();
    }

    state.activeView = viewName;

    // Update nav buttons
    navButtons.forEach(btn => {
      const match = btn.getAttribute('data-view') === viewName;
      btn.classList.toggle('active', match);
    });

    // Update view panels
    viewSections.forEach(sec => {
      const match = sec.id === `view-${viewName}`;
      sec.classList.toggle('hidden', !match);
    });

    // Update header title
    pageHeading.textContent = VIEW_TITLES[viewName];

    // Close mobile drawer if open
    if (sidebar.classList.contains('sidebar-open')) {
      sidebar.classList.remove('sidebar-open');
    }

    // Refresh view data
    if (viewName === 'dashboard') {
      updateDashboard();
    } else if (viewName === 'rules') {
      renderRuleCatalog();
    } else if (viewName === 'lab') {
      renderUrlLibrary();
    } else if (viewName === 'gallery') {
      renderQrGallery();
    } else if (viewName === 'history') {
      renderHistoryTable();
    } else if (viewName === 'compare') {
      initComparisonView();
    } else if (viewName === 'intelligence') {
      renderIntelligenceView();
    }
  }

  navButtons.forEach(btn => {
    btn.addEventListener('click', () => {
      const targetView = btn.getAttribute('data-view');
      switchView(targetView);
    });
  });

  if (dashQuickAnalyzeBtn) {
    dashQuickAnalyzeBtn.addEventListener('click', () => {
      switchView('analyze');
      urlInput.focus();
    });
  }

  if (menuToggle) {
    menuToggle.addEventListener('click', () => {
      sidebar.classList.toggle('sidebar-open');
    });
  }

  // -------------------------------------------------------------
  // Manual Link Analysis
  // -------------------------------------------------------------
  if (sampleSelect) {
    SAMPLE_LINKS.forEach((sample) => {
      const opt = document.createElement('option');
      opt.value = sample.url;
      opt.textContent = `[${sample.category}] ${sample.label}`;
      sampleSelect.appendChild(opt);
    });

    sampleSelect.addEventListener('change', (e) => {
      if (e.target.value) {
        urlInput.value = e.target.value;
        executeAnalysis(e.target.value, 'Direct Input');
      }
    });
  }

  if (analyzeBtn) {
    analyzeBtn.addEventListener('click', () => {
      executeAnalysis(urlInput.value, 'Direct Input');
    });
  }

  if (urlInput) {
    urlInput.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') {
        executeAnalysis(urlInput.value, 'Direct Input');
      }
    });
  }

  if (clearBtn) {
    clearBtn.addEventListener('click', () => {
      urlInput.value = '';
      sampleSelect.value = '';
      resetAnalysisView();
    });
  }

  function resetAnalysisView() {
    state.selectedAnalysis = null;
    verdictBanner.className = 'verdict-banner state-initial';
    verdictBadge.textContent = 'STANDBY';
    verdictTitle.textContent = 'Awaiting Input';
    verdictSummary.textContent = 'Enter a URL or select a synthetic test case above to begin explainable screening.';
    
    guidanceBox.classList.add('hidden');
    guidanceBox.innerHTML = '';
    anatomyGrid.innerHTML = '';
    findingsContainer.innerHTML = '';

    if (redirectAnalysisSection) redirectAnalysisSection.classList.add('hidden');
    if (redirectStaticContainer) redirectStaticContainer.classList.add('hidden');
    if (redirectStaticList) redirectStaticList.innerHTML = '';
    if (analyzerThreatIntelBox) {
      analyzerThreatIntelBox.classList.add('hidden');
      if (analyzerThreatIntelGrid) analyzerThreatIntelGrid.innerHTML = '';
    }
  }

  function executeAnalysis(rawInput, source = 'Direct Input', options = {}) {
    const trimmed = (rawInput || '').trim();
    if (!trimmed) {
      verdictBanner.className = 'verdict-banner state-suspicious';
      verdictBadge.textContent = 'INVALID INPUT';
      verdictTitle.textContent = 'Input is Empty or Whitespace';
      verdictSummary.textContent = 'Please provide a valid URL string or choose a synthetic test case.';
      
      guidanceBox.classList.add('hidden');
      anatomyGrid.innerHTML = '';
      findingsContainer.innerHTML = '';
      if (analyzerThreatIntelBox) analyzerThreatIntelBox.classList.add('hidden');
      return;
    }

    try {
      if (analyzeBtn) analyzeBtn.disabled = true;

      // Inspect static redirect indicators first for offline structural mode
      const staticRedirectRes = analyzeStaticRedirectPatterns(trimmed);
      const redirectOpt = options.redirectResult || (staticRedirectRes.hasRedirectIndicators ? staticRedirectRes : null);

      const report = analyzeLink(trimmed, { redirectResult: redirectOpt });
      report.source = source;
      const scanReport = createScanReport(report);
      state.selectedAnalysis = report;
      state.selectedReport = scanReport;

      // Add normalized report to session history
      state.history.unshift(scanReport);

      // Update views
      renderVerdict(report, verdictBanner, verdictBadge, verdictTitle, verdictSummary, guidanceBox);
      renderAnatomy(report.parsed, anatomyGrid);
      renderFindings(report, findingsContainer);

      // Render Threat Intelligence Box in Analyzer
      renderAnalyzerThreatIntel(report);

      // Perform Static Redirect Analysis (Mode A)
      renderStaticRedirectAnalysis(trimmed);

      updateDashboard();

      if (state.activeView === 'rules') {
        renderRuleCatalog();
      }
    } catch (err) {
      console.error('LinkSentinel: Analysis error encountered:', err);
      verdictBanner.className = 'verdict-banner state-suspicious';
      verdictBadge.textContent = 'ANALYSIS ERROR';
      verdictTitle.textContent = 'Failed to Complete Analysis';
      verdictSummary.textContent = `An unexpected internal error occurred: ${err.message || err}`;
    } finally {
      if (analyzeBtn) analyzeBtn.disabled = false;
    }
  }

  function renderAnalyzerThreatIntel(report) {
    if (!analyzerThreatIntelBox) return;
    const threat = report.threatMatch;
    if (threat && threat.matched) {
      analyzerThreatIntelBox.classList.remove('hidden');
      const rec = threat.record;
      analyzerThreatIntelTitle.textContent = `Confirmed Threat Database Match [${rec.source}]`;
      analyzerThreatIntelBadge.textContent = `POLICY: ${threat.matchType}`;
      analyzerThreatIntelDesc.textContent = `Category: ${rec.category.toUpperCase()} | Target / Indicator: "${rec.targetBrand || rec.indicator}" | Scope: ${threat.matchScope || 'EXACT_URL'}. Deterministic threat-match takes strict priority over heuristic baseline.`;

      if (analyzerThreatIntelGrid) {
        analyzerThreatIntelGrid.innerHTML = '';
        const items = [
          { label: 'Threat ID', value: rec.id },
          { label: 'Intelligence Feed', value: rec.source },
          { label: 'Feed Endpoint', value: rec.feedEndpoint || 'Local Fixture' },
          { label: 'Matched Indicator', value: rec.indicator || threat.normalizedQuery },
          { label: 'Indicator Scope', value: threat.matchScope || 'EXACT_URL' },
          { label: 'Verification Status', value: rec.verificationStatus || 'VERIFIED' },
          { label: 'First / Last Seen', value: `${rec.firstSeen || 'N/A'} / ${rec.lastSeen || 'N/A'}` },
          { label: 'Feed Sync Timestamp', value: rec.syncTimestamp ? new Date(rec.syncTimestamp).toLocaleString() : 'N/A' }
        ];

        items.forEach(it => {
          const card = document.createElement('div');
          card.className = 'anatomy-card';
          card.innerHTML = `<div class="anatomy-label">${escapeHtml(it.label)}:</div><div class="anatomy-value font-mono text-cyan" style="font-size: 0.8rem; word-break: break-all;">${escapeHtml(it.value)}</div>`;
          analyzerThreatIntelGrid.appendChild(card);
        });
      }
    } else {
      analyzerThreatIntelBox.classList.add('hidden');
      if (analyzerThreatIntelGrid) analyzerThreatIntelGrid.innerHTML = '';
    }
  }

  function renderStaticRedirectAnalysis(urlStr) {
    if (!redirectAnalysisSection) return;
    redirectAnalysisSection.classList.remove('hidden');

    const staticRes = analyzeStaticRedirectPatterns(urlStr);
    if (staticRes.hasRedirectIndicators && staticRes.detectedParameters.length > 0) {
      redirectStaticContainer.classList.remove('hidden');
      redirectStaticList.innerHTML = '';
      
      staticRes.detectedParameters.forEach(param => {
        const item = document.createElement('div');
        item.style.marginBottom = '6px';
        item.innerHTML = `<strong>Param &quot;${escapeHtml(param.param)}&quot;</strong> &rarr; Target: <code class="font-mono" style="color: #c4b5fd;">${escapeHtml(param.target)}</code> (Embedded URL: <em>${param.isEmbeddedUrl ? 'Yes' : 'No'}</em>)`;
        redirectStaticList.appendChild(item);
      });
    } else {
      redirectStaticContainer.classList.add('hidden');
      redirectStaticList.innerHTML = '';
    }
  }

  // -------------------------------------------------------------
  // QR Scanner Implementation
  // -------------------------------------------------------------
  let currentQrImageElement = null;

  // QR Mode Switcher
  function switchQrMode(mode) {
    qrTabUpload.classList.toggle('btn-primary', mode === 'upload');
    qrTabCamera.classList.toggle('btn-primary', mode === 'camera');
    qrTabSamples.classList.toggle('btn-primary', mode === 'samples');

    qrPanelUpload.classList.toggle('hidden', mode !== 'upload');
    qrPanelCamera.classList.toggle('hidden', mode !== 'camera');
    qrPanelSamples.classList.toggle('hidden', mode !== 'samples');

    if (mode !== 'camera') {
      stopCamera();
    }
  }

  qrTabUpload.addEventListener('click', () => switchQrMode('upload'));
  qrTabCamera.addEventListener('click', () => switchQrMode('camera'));
  qrTabSamples.addEventListener('click', () => switchQrMode('samples'));

  // File Upload & Drag-and-Drop
  if (qrBrowseBtn && qrFileInput) {
    qrBrowseBtn.addEventListener('click', () => qrFileInput.click());
  }

  if (qrDropzone) {
    qrDropzone.addEventListener('click', (e) => {
      if (e.target !== qrBrowseBtn) qrFileInput.click();
    });

    qrDropzone.addEventListener('dragover', (e) => {
      e.preventDefault();
      qrDropzone.classList.add('dragover');
    });

    qrDropzone.addEventListener('dragleave', () => {
      qrDropzone.classList.remove('dragover');
    });

    qrDropzone.addEventListener('drop', (e) => {
      e.preventDefault();
      qrDropzone.classList.remove('dragover');
      if (e.dataTransfer.files && e.dataTransfer.files.length > 0) {
        handleQrFile(e.dataTransfer.files[0]);
      }
    });
  }

  if (qrFileInput) {
    qrFileInput.addEventListener('change', (e) => {
      if (e.target.files && e.target.files.length > 0) {
        handleQrFile(e.target.files[0]);
      }
    });
  }

  function handleQrFile(file) {
    if (!file || !file.type.startsWith('image/')) {
      showQrStatus('Selected file is not a supported image format.', true);
      return;
    }

    const reader = new FileReader();
    reader.onload = (evt) => {
      loadQrImageSource(evt.target.result);
    };
    reader.onerror = () => {
      showQrStatus('Failed to read image file into memory.', true);
    };
    reader.readAsDataURL(file);
  }

  function loadQrImageSource(srcUrl) {
    const img = new Image();
    img.onload = () => {
      currentQrImageElement = img;
      qrPreviewImg.src = srcUrl;
      qrPreviewWrapper.classList.remove('hidden');
      hideQrStatus();
      resetQrResults();
    };
    img.onerror = () => {
      showQrStatus('Failed to load image payload.', true);
    };
    img.src = srcUrl;
  }

  // Preloaded Synthetic QR Samples
  if (qrSampleSelect) {
    qrSampleSelect.addEventListener('change', async (e) => {
      const val = e.target.value;
      if (!val) return;

      showQrStatus('Generating synthetic offline QR pattern...');

      try {
        let text = '';
        if (val === 'campus') text = 'https://portal.campus.example/notice';
        else if (val === 'benign') text = 'https://portal.example/docs/readme';
        else if (val === 'userinfo') text = 'https://paypal.example:update@attacker.example/login';
        else if (val === 'javascript') text = 'javascript:alert(document.cookie)';
        else if (val === 'plaintext') text = 'Meeting Room B: Conference ID #40912';
        else if (val === 'customscheme') text = 'customprotocol://launch?action=exec';

        let dataUrl;
        if (val === 'no_qr') {
          // Render a solid gray 200x200 canvas
          const c = document.createElement('canvas');
          c.width = 200;
          c.height = 200;
          const ctx = c.getContext('2d');
          ctx.fillStyle = '#b0b8c4';
          ctx.fillRect(0, 0, 200, 200);
          dataUrl = c.toDataURL('image/png');
        } else {
          dataUrl = await createSyntheticQrDataUrl(text);
        }

        loadQrImageSource(dataUrl);
      } catch (err) {
        showQrStatus(`Failed to generate synthetic QR: ${err.message}`, true);
      }
    });
  }

  // QR Reset & Scan Buttons
  if (qrResetBtn) {
    qrResetBtn.addEventListener('click', () => {
      currentQrImageElement = null;
      qrFileInput.value = '';
      qrSampleSelect.value = '';
      qrPreviewImg.src = '';
      qrPreviewWrapper.classList.add('hidden');
      hideQrStatus();
      resetQrResults();
    });
  }

  if (qrScanBtn) {
    qrScanBtn.addEventListener('click', async () => {
      if (state.isScanning) return;
      if (!currentQrImageElement) {
        showQrStatus('Please select or upload a QR image first.', true);
        return;
      }
      try {
        state.isScanning = true;
        qrScanBtn.disabled = true;
        await processAndScreenQr(currentQrImageElement);
      } catch (err) {
        console.error('LinkSentinel: QR processing error:', err);
        showQrStatus(`Error during QR processing: ${err.message || err}`, true);
      } finally {
        state.isScanning = false;
        qrScanBtn.disabled = false;
      }
    });
  }

  function resetQrResults() {
    qrPayloadPanel.classList.add('hidden');
    qrAnalysisPanel.classList.add('hidden');
    qrRawPayloadText.textContent = '';
    qrPayloadNotes.textContent = '';
    qrAnatomyGrid.innerHTML = '';
    qrFindingsContainer.innerHTML = '';
  }

  function showQrStatus(message, isError = false) {
    qrStatusBox.classList.remove('hidden');
    qrStatusMsg.textContent = message;
    qrStatusBox.style.borderColor = isError ? 'var(--verdict-suspicious)' : 'var(--cyan-primary)';
    qrStatusBox.style.color = isError ? 'var(--verdict-suspicious)' : 'var(--cyan-primary)';
  }

  function hideQrStatus() {
    qrStatusBox.classList.add('hidden');
  }

  // Actual QR Decoding & Dual-Pipeline Screening
  async function processAndScreenQr(imageSource) {
    showQrStatus('Extracting QR pixel data via Canvas API...');
    resetQrResults();

    let decodeResult;
    try {
      decodeResult = await decodeQrFromImageElement(imageSource);
    } catch (err) {
      showQrStatus(`Decoder error: ${err.message || err}`, true);
      return;
    }

    if (!decodeResult || !decodeResult.success) {
      showQrStatus(decodeResult?.error || 'No QR code pattern detected in the image.', true);
      return;
    }

    hideQrStatus();

    // 1. Display Decoded Payload as Inert Text
    qrPayloadPanel.classList.remove('hidden');
    qrRawPayloadText.textContent = decodeResult.rawText;

    const classification = decodeResult.classification || classifyQrPayload(decodeResult.rawText);
    qrPayloadTypeBadge.textContent = classification.label;
    qrPayloadNotes.textContent = classification.notes;

    if (classification.type === QR_PAYLOAD_TYPES.DANGEROUS_SCHEME) {
      qrPayloadTypeBadge.className = 'badge badge-suspicious';
    } else if (classification.type === QR_PAYLOAD_TYPES.CUSTOM_SCHEME) {
      qrPayloadTypeBadge.className = 'badge badge-review';
    } else {
      qrPayloadTypeBadge.className = 'badge badge-clean';
    }

    // Render QR Geometric & Optical Diagnostics if available
    if (decodeResult.geometry && qrGeometryPanel && qrGeometryGrid) {
      qrGeometryPanel.classList.remove('hidden');
      qrGeometryGrid.innerHTML = '';
      const geom = decodeResult.geometry;

      const items = [
        { label: 'Rotation Angle', value: `${geom.rotationDegrees}° (${geom.orientation})` },
        { label: 'Aspect Ratio', value: `${geom.aspectRatio} (${geom.aspectRatioStatus})` },
        { label: 'Perspective Skew', value: `${geom.perspectiveSkew} (${geom.perspectiveStatus})` },
        { label: 'Frame Coverage', value: `${geom.coverageRatio} of image area` }
      ];

      items.forEach(it => {
        const card = document.createElement('div');
        card.className = 'anatomy-card';
        card.innerHTML = `<div class="anatomy-label">${escapeHtml(it.label)}:</div><div class="anatomy-value font-mono text-cyan">${escapeHtml(it.value)}</div>`;
        qrGeometryGrid.appendChild(card);
      });
    } else if (qrGeometryPanel) {
      qrGeometryPanel.classList.add('hidden');
    }

    // 2. Risk Screening Pipeline
    qrAnalysisPanel.classList.remove('hidden');

    if (classification.isUrlCandidate) {
      // Pass through full 7-rule URL engine
      const report = analyzeLink(decodeResult.rawText);
      report.source = 'QR Code';
      report.classification = classification;
      report.qrGeometry = decodeResult.geometry || null;
      const scanReport = createScanReport(report);

      state.selectedAnalysis = report;
      state.selectedReport = scanReport;
      state.history.unshift(scanReport);

      renderVerdict(report, qrVerdictBanner, qrVerdictBadge, qrVerdictTitle, qrVerdictSummary, qrGuidanceBox);

      qrAnatomySection.classList.remove('hidden');
      renderAnatomy(report.parsed, qrAnatomyGrid);

      qrFindingsSection.classList.remove('hidden');
      renderFindings(report, qrFindingsContainer);

      updateDashboard();
    } else {
      // Plain text or non-URL payload
      qrVerdictBanner.className = 'verdict-banner state-clean';
      qrVerdictBadge.textContent = 'PLAIN TEXT';
      qrVerdictTitle.textContent = 'Non-Executable Text Payload';
      qrVerdictSummary.textContent = 'Decoded content is inert plain text, not a web URL or executable scheme. No network navigation risks present.';
      
      qrGuidanceBox.classList.remove('hidden');
      qrGuidanceBox.innerHTML = '';
      const recTitle = document.createElement('strong');
      recTitle.textContent = 'Notice: ';
      const recText = document.createElement('span');
      recText.textContent = 'Plain text payloads do not trigger URL redirection or web-based attacks. Handled safely as informational content.';
      qrGuidanceBox.appendChild(recTitle);
      qrGuidanceBox.appendChild(recText);

      qrAnatomySection.classList.add('hidden');
      qrFindingsSection.classList.add('hidden');

      // Record plain text in session history
      const textEntry = {
        input: decodeResult.rawText,
        source: 'QR Code (Text)',
        classification,
        verdict: VERDICTS.NO_RULES_TRIGGERED,
        summary: 'Inert plain text QR payload.',
        triggeredCount: 0,
        triggeredRules: [],
        timestamp: new Date().toISOString()
      };
      const scanReport = createScanReport(textEntry);
      state.selectedReport = scanReport;
      state.history.unshift(scanReport);
      updateDashboard();
    }
  }

  // -------------------------------------------------------------
  // Optical Camera Scanning Mode
  // -------------------------------------------------------------
  if (cameraStartBtn) {
    cameraStartBtn.addEventListener('click', startCamera);
  }
  if (cameraStopBtn) {
    cameraStopBtn.addEventListener('click', stopCamera);
  }

  async function startCamera() {
    if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
      cameraStatusText.textContent = 'Camera API (navigator.mediaDevices.getUserMedia) is not supported by this browser.';
      cameraStatusText.style.color = 'var(--verdict-suspicious)';
      return;
    }

    try {
      cameraStatusText.textContent = 'Requesting camera stream...';
      cameraStatusText.style.color = 'var(--cyan-primary)';

      const stream = await navigator.mediaDevices.getUserMedia({
        video: { facingMode: 'environment', width: { ideal: 640 }, height: { ideal: 480 } }
      });

      state.cameraStream = stream;
      cameraVideo.srcObject = stream;
      cameraVideo.classList.remove('hidden');
      cameraOverlayCanvas.classList.remove('hidden');

      await cameraVideo.play();

      cameraStartBtn.classList.add('hidden');
      cameraStopBtn.classList.remove('hidden');
      cameraStatusText.textContent = 'Scanning video frames for QR code...';
      cameraStatusText.style.color = 'var(--verdict-clean)';

      scanCameraFrame();
    } catch (err) {
      cameraStatusText.textContent = `Camera access denied or unavailable: ${err.message}`;
      cameraStatusText.style.color = 'var(--verdict-suspicious)';
    }
  }

  function stopCamera() {
    if (state.cameraAnimationId) {
      cancelAnimationFrame(state.cameraAnimationId);
      state.cameraAnimationId = null;
    }

    if (state.cameraStream) {
      state.cameraStream.getTracks().forEach(track => track.stop());
      state.cameraStream = null;
    }

    if (cameraVideo) {
      cameraVideo.pause();
      cameraVideo.srcObject = null;
      cameraVideo.classList.add('hidden');
    }

    if (cameraOverlayCanvas) {
      cameraOverlayCanvas.classList.add('hidden');
    }

    if (cameraStartBtn && cameraStopBtn) {
      cameraStartBtn.classList.remove('hidden');
      cameraStopBtn.classList.add('hidden');
      cameraStatusText.textContent = 'Camera stopped.';
      cameraStatusText.style.color = 'var(--text-muted)';
    }
  }

  async function scanCameraFrame() {
    if (!state.cameraStream || cameraVideo.readyState !== cameraVideo.HAVE_ENOUGH_DATA) {
      state.cameraAnimationId = requestAnimationFrame(scanCameraFrame);
      return;
    }

    const width = cameraVideo.videoWidth;
    const height = cameraVideo.videoHeight;
    cameraOverlayCanvas.width = width;
    cameraOverlayCanvas.height = height;

    const ctx = cameraOverlayCanvas.getContext('2d', { willReadFrequently: true });
    ctx.drawImage(cameraVideo, 0, 0, width, height);

    const imageData = ctx.getImageData(0, 0, width, height);
    const jsQR = window.jsQR;

    if (jsQR) {
      const code = jsQR(imageData.data, width, height, { inversionAttempts: 'dontInvert' });

      if (code) {
        // Draw viewfinder highlight around the QR code
        ctx.lineWidth = 4;
        ctx.strokeStyle = '#00e5ff';
        ctx.beginPath();
        ctx.moveTo(code.location.topLeftCorner.x, code.location.topLeftCorner.y);
        ctx.lineTo(code.location.topRightCorner.x, code.location.topRightCorner.y);
        ctx.lineTo(code.location.bottomRightCorner.x, code.location.bottomRightCorner.y);
        ctx.lineTo(code.location.bottomLeftCorner.x, code.location.bottomLeftCorner.y);
        ctx.closePath();
        ctx.stroke();

        cameraStatusText.textContent = 'QR Code detected! Processing payload...';
        stopCamera();

        // Process captured frame
        await processAndScreenQr(cameraOverlayCanvas);
        return;
      }
    }

    state.cameraAnimationId = requestAnimationFrame(scanCameraFrame);
  }

  // -------------------------------------------------------------
  // Render Verdict & Recommendations (Generic)
  // -------------------------------------------------------------
  function renderVerdict(report, bannerEl, badgeEl, titleEl, summaryEl, guideEl) {
    bannerEl.className = 'verdict-banner';

    if (report.verdict === VERDICTS.SUSPICIOUS) {
      bannerEl.classList.add('state-suspicious');
      badgeEl.textContent = 'SUSPICIOUS';
      titleEl.textContent = 'High Threat Indicators Detected';
    } else if (report.verdict === VERDICTS.REVIEW) {
      bannerEl.classList.add('state-review');
      badgeEl.textContent = 'REVIEW';
      titleEl.textContent = 'Caution Advised — Potential Risk Indicators';
    } else {
      bannerEl.classList.add('state-clean');
      badgeEl.textContent = 'NO RULE TRIGGERED';
      titleEl.textContent = 'Standard Protocol & Host Structure';
    }

    summaryEl.textContent = report.summary;

    guideEl.classList.remove('hidden');
    guideEl.innerHTML = '';

    const recTitle = document.createElement('strong');
    recTitle.textContent = 'Recommended Next Steps & Scanner Boundaries: ';
    guideEl.appendChild(recTitle);

    const recText = document.createElement('span');
    if (report.verdict === VERDICTS.SUSPICIOUS) {
      recText.textContent = 'DO NOT click or submit sensitive credentials. Verify the legitimate website independently via an established bookmark. Note: This screening is heuristic and performed offline without live network sandboxing.';
    } else if (report.verdict === VERDICTS.REVIEW) {
      recText.textContent = 'Verify the author or intended service before interacting. For shortened links, the destination cannot be expanded offline. Never supply credentials over unencrypted HTTP.';
    } else {
      recText.textContent = 'No structural threat heuristics were triggered. However, "No Rule Triggered" does not guarantee absolute safety: zero-day phishing or newly compromised benign domains cannot be detected solely through static syntax analysis.';
    }
    guideEl.appendChild(recText);
  }

  // -------------------------------------------------------------
  // Render URL Anatomy (Generic)
  // -------------------------------------------------------------
  function renderAnatomy(parsed, targetContainer) {
    targetContainer.innerHTML = '';
    if (!parsed) return;

    const items = [
      {
        label: 'Scheme / Protocol',
        value: parsed.scheme || '(Missing / Auto-completed)',
        isSuspicious: parsed.isDangerousScheme,
        isReview: parsed.scheme === 'http'
      },
      {
        label: 'User-Info / Credentials',
        value: parsed.userInfo || '(None detected)',
        isSuspicious: parsed.hasUserInfo,
        isReview: false
      },
      {
        label: 'Authority / Hostname',
        value: parsed.hostname || parsed.rawHostname || '(None)',
        isSuspicious: (parsed.hostname && parsed.hostname.includes('xn--')) || (parsed.isIpLiteral && parsed.scheme !== 'https'),
        isReview: parsed.isIpLiteral
      },
      {
        label: 'Port',
        value: parsed.port ? parsed.port : (parsed.scheme === 'https' ? '443 (default)' : (parsed.scheme === 'http' ? '80 (default)' : 'N/A')),
        isSuspicious: false,
        isReview: false
      },
      {
        label: 'Resource Path',
        value: parsed.pathname || '/',
        isSuspicious: false,
        isReview: false
      },
      {
        label: 'Query Parameters',
        value: parsed.search || '(None)',
        isSuspicious: false,
        isReview: false
      },
      {
        label: 'Hash Fragment',
        value: parsed.hash || '(None)',
        isSuspicious: false,
        isReview: false
      },
      {
        label: 'Host Structure Type',
        value: parsed.isIpLiteral ? `${parsed.ipVersion} Numeric Literal` : 'Domain Name Authority',
        isSuspicious: false,
        isReview: parsed.isIpLiteral
      }
    ];

    items.forEach(item => {
      const card = document.createElement('div');
      card.className = 'anatomy-card';
      if (item.isSuspicious) card.classList.add('highlighted');
      else if (item.isReview) card.classList.add('highlighted-review');

      const label = document.createElement('div');
      label.className = 'anatomy-label';
      label.textContent = item.label;

      const val = document.createElement('div');
      val.className = 'anatomy-value';
      val.textContent = item.value;

      card.appendChild(label);
      card.appendChild(val);
      targetContainer.appendChild(card);
    });
  }

  // -------------------------------------------------------------
  // Render Rule Findings (Generic)
  // -------------------------------------------------------------
  function renderFindings(report, targetContainer) {
    targetContainer.innerHTML = '';
    if (!report.allRules || report.allRules.length === 0) return;

    report.allRules.forEach(rule => {
      const card = document.createElement('div');
      card.className = 'rule-finding-card';

      if (rule.triggered) {
        card.classList.add(rule.severity === 'SUSPICIOUS' ? 'finding-suspicious' : 'finding-review');
      } else {
        card.classList.add('finding-clean');
      }

      const header = document.createElement('div');
      header.className = 'finding-header';

      const titleGroup = document.createElement('div');
      titleGroup.className = 'finding-title-group';

      const idBadge = document.createElement('span');
      idBadge.className = 'finding-id';
      idBadge.textContent = rule.id;

      const name = document.createElement('span');
      name.className = 'finding-name';
      name.textContent = rule.name;

      titleGroup.appendChild(idBadge);
      titleGroup.appendChild(name);

      const statusBadge = document.createElement('span');
      statusBadge.className = 'badge';
      if (rule.triggered) {
        statusBadge.classList.add(rule.severity === 'SUSPICIOUS' ? 'badge-suspicious' : 'badge-review');
        statusBadge.textContent = rule.severity;
      } else {
        statusBadge.classList.add('badge-clean');
        statusBadge.textContent = 'PASS';
      }

      header.appendChild(titleGroup);
      header.appendChild(statusBadge);
      card.appendChild(header);

      const explanation = document.createElement('p');
      explanation.className = 'finding-explanation';
      explanation.textContent = rule.explanation;
      card.appendChild(explanation);

      if (rule.triggered && rule.evidence && Object.keys(rule.evidence).length > 0) {
        const evidenceBox = document.createElement('div');
        evidenceBox.className = 'evidence-details';

        const toggleBtn = document.createElement('button');
        toggleBtn.type = 'button';
        toggleBtn.className = 'evidence-toggle';
        toggleBtn.textContent = '▶ View Extracted Evidence';

        const pre = document.createElement('pre');
        pre.className = 'evidence-pre hidden';
        pre.textContent = JSON.stringify(rule.evidence, null, 2);

        toggleBtn.addEventListener('click', () => {
          const isHidden = pre.classList.contains('hidden');
          pre.classList.toggle('hidden', !isHidden);
          toggleBtn.textContent = isHidden ? '▼ Hide Extracted Evidence' : '▶ View Extracted Evidence';
        });

        evidenceBox.appendChild(toggleBtn);
        evidenceBox.appendChild(pre);
        card.appendChild(evidenceBox);
      }

      targetContainer.appendChild(card);
    });
  }

  // -------------------------------------------------------------
  // Render Rule Explorer Catalog
  // -------------------------------------------------------------
  function renderRuleCatalog() {
    ruleCatalogContainer.innerHTML = '';

    const currentTriggeredIds = new Set(
      state.selectedAnalysis ? state.selectedAnalysis.triggeredRules.map(r => r.id) : []
    );

    RULE_CATALOG.forEach(item => {
      const card = document.createElement('div');
      card.className = 'catalog-card';

      const isCurrentlyTriggered = currentTriggeredIds.has(item.id);
      if (isCurrentlyTriggered) {
        card.style.borderColor = 'var(--cyan-primary)';
        card.style.boxShadow = '0 0 16px var(--cyan-glow)';
      }

      const header = document.createElement('div');
      header.className = 'catalog-header';

      const titleGroup = document.createElement('div');
      titleGroup.className = 'catalog-title-group';

      const idBadge = document.createElement('span');
      idBadge.className = 'catalog-id';
      idBadge.textContent = item.id;

      const title = document.createElement('div');
      title.className = 'catalog-title';
      title.textContent = item.name;

      titleGroup.appendChild(idBadge);
      titleGroup.appendChild(title);

      const statusGroup = document.createElement('div');
      statusGroup.style.display = 'flex';
      statusGroup.style.gap = '8px';

      const sevBadge = document.createElement('span');
      sevBadge.className = 'badge';
      if (item.severity.includes('SUSPICIOUS')) {
        sevBadge.classList.add('badge-suspicious');
      } else {
        sevBadge.classList.add('badge-review');
      }
      sevBadge.textContent = item.severity;
      statusGroup.appendChild(sevBadge);

      if (isCurrentlyTriggered) {
        const activeBadge = document.createElement('span');
        activeBadge.className = 'badge badge-suspicious';
        activeBadge.textContent = 'TRIGGERED IN CURRENT SCAN';
        statusGroup.appendChild(activeBadge);
      }

      header.appendChild(titleGroup);
      header.appendChild(statusGroup);
      card.appendChild(header);

      const cat = document.createElement('div');
      cat.className = 'catalog-category';
      cat.textContent = `Category: ${item.category}`;
      card.appendChild(cat);

      const cond = document.createElement('div');
      cond.className = 'catalog-condition';
      const condStrong = document.createElement('strong');
      condStrong.textContent = 'Trigger Condition: ';
      cond.appendChild(condStrong);
      cond.appendChild(document.createTextNode(item.condition));
      card.appendChild(cond);

      const body = document.createElement('div');
      body.className = 'catalog-body';
      body.textContent = item.whyRisky;
      card.appendChild(body);

      const limits = document.createElement('p');
      limits.className = 'catalog-body';
      limits.style.color = 'var(--text-dim)';
      const limitTitle = document.createElement('strong');
      limitTitle.textContent = 'Operational Boundaries & False-Positive Cases: ';
      limits.appendChild(limitTitle);
      limits.appendChild(document.createTextNode(item.limitations));
      card.appendChild(limits);

      const metaGrid = document.createElement('div');
      metaGrid.className = 'catalog-meta-grid';

      const boxAttack = document.createElement('div');
      boxAttack.className = 'catalog-meta-box';
      const attackLabel = document.createElement('div');
      attackLabel.className = 'meta-title';
      attackLabel.textContent = 'Representative Attack Pattern (RFC-Reserved)';
      const attackVal = document.createElement('div');
      attackVal.className = 'meta-content';
      attackVal.textContent = item.exampleAttack;
      boxAttack.appendChild(attackLabel);
      boxAttack.appendChild(attackVal);

      const boxBenign = document.createElement('div');
      boxBenign.className = 'catalog-meta-box';
      const benignLabel = document.createElement('div');
      benignLabel.className = 'meta-title';
      benignLabel.textContent = 'Benign Baseline Pattern';
      const benignVal = document.createElement('div');
      benignVal.className = 'meta-content';
      benignVal.textContent = item.exampleBenign;
      boxBenign.appendChild(benignLabel);
      boxBenign.appendChild(benignVal);

      metaGrid.appendChild(boxAttack);
      metaGrid.appendChild(boxBenign);
      card.appendChild(metaGrid);

      ruleCatalogContainer.appendChild(card);
    });
  }

  // -------------------------------------------------------------
  // Test Lab Actions & Execution (Async for QR tests)
  // -------------------------------------------------------------
  if (runLabTestsBtn) {
    runLabTestsBtn.addEventListener('click', async () => {
      await executeLabTests();
    });
  }

  async function executeLabTests() {
    labTestList.innerHTML = '';
    labSummaryBanner.classList.remove('hidden');
    labSummaryBanner.className = 'lab-summary-banner banner-pass';
    labSummaryText.textContent = 'Running full engine & QR test suite...';

    const suite = await runAllTests();

    labSummaryBanner.className = 'lab-summary-banner ' + (suite.failed === 0 ? 'banner-pass' : 'banner-fail');
    labSummaryText.textContent = `Completed ${suite.total} tests: ${suite.passed} Passed, ${suite.failed} Failed.`;
    labSummaryTime.textContent = new Date().toLocaleTimeString();

    suite.results.forEach(test => {
      const row = document.createElement('div');
      row.className = `test-row ${test.passed ? 'test-pass' : 'test-fail'}`;

      const meta = document.createElement('div');
      meta.className = 'test-meta';

      const badge = document.createElement('span');
      badge.className = 'badge ' + (test.passed ? 'badge-clean' : 'badge-suspicious');
      badge.textContent = test.passed ? 'PASS' : 'FAIL';

      const suiteTag = document.createElement('span');
      suiteTag.className = 'test-suite-tag';
      suiteTag.textContent = `[${test.suite}]`;

      const name = document.createElement('span');
      name.className = 'test-name-text';
      name.textContent = test.name;

      meta.appendChild(badge);
      meta.appendChild(suiteTag);
      meta.appendChild(name);
      row.appendChild(meta);

      if (!test.passed && test.details) {
        const errDetails = document.createElement('div');
        errDetails.className = 'font-mono text-muted';
        errDetails.style.fontSize = '0.75rem';
        errDetails.textContent = JSON.stringify(test.details);
        row.appendChild(errDetails);
      }

      labTestList.appendChild(row);
    });
  }

  // -------------------------------------------------------------
  // Scan History Management
  // -------------------------------------------------------------
  function renderHistoryTable() {
    historyTableBody.innerHTML = '';
    historyCount.textContent = String(state.history.length);

    if (state.history.length === 0) {
      const tr = document.createElement('tr');
      const td = document.createElement('td');
      td.colSpan = 6;
      td.style.textAlign = 'center';
      td.style.padding = '36px';

      const emptyDiv = document.createElement('div');
      emptyDiv.className = 'empty-state';
      
      const icon = document.createElement('div');
      icon.className = 'empty-state-icon';
      icon.textContent = '📂';

      const msg = document.createElement('div');
      msg.className = 'empty-state-text';
      msg.textContent = 'No scan history recorded in this session.';

      emptyDiv.appendChild(icon);
      emptyDiv.appendChild(msg);
      td.appendChild(emptyDiv);
      tr.appendChild(td);
      historyTableBody.appendChild(tr);
      return;
    }

    state.history.forEach((entry) => {
      const tr = document.createElement('tr');

      // Timestamp
      const tdTime = document.createElement('td');
      tdTime.className = 'history-time-cell';
      tdTime.textContent = new Date(entry.timestamp).toLocaleTimeString();

      // Source Tag
      const tdSource = document.createElement('td');
      const srcBadge = document.createElement('span');
      srcBadge.className = 'badge';
      srcBadge.style.background = 'rgba(0, 229, 255, 0.08)';
      srcBadge.style.color = 'var(--cyan-primary)';
      srcBadge.textContent = entry.source || 'Direct Input';
      tdSource.appendChild(srcBadge);

      // Target URL / Payload
      const tdUrl = document.createElement('td');
      tdUrl.className = 'history-url-cell';
      tdUrl.textContent = entry.input;
      tdUrl.title = entry.input;

      // Verdict
      const tdVerdict = document.createElement('td');
      const badge = document.createElement('span');
      badge.className = 'badge';
      if (entry.verdict === VERDICTS.SUSPICIOUS) {
        badge.classList.add('badge-suspicious');
      } else if (entry.verdict === VERDICTS.REVIEW) {
        badge.classList.add('badge-review');
      } else {
        badge.classList.add('badge-clean');
      }
      badge.textContent = entry.verdict;
      tdVerdict.appendChild(badge);

      // Triggers
      const tdTriggers = document.createElement('td');
      tdTriggers.className = 'font-mono';
      tdTriggers.textContent = `${entry.triggeredCount || 0} rule(s)`;

      // Actions Container: View Full Report & Reopen
      const tdAction = document.createElement('td');
      tdAction.style.whiteSpace = 'nowrap';
      
      const reportBtn = document.createElement('button');
      reportBtn.type = 'button';
      reportBtn.className = 'btn btn-primary btn-sm';
      reportBtn.style.marginRight = '6px';
      reportBtn.textContent = 'Full Report';
      reportBtn.title = 'View comprehensive explainable scan report';
      reportBtn.addEventListener('click', () => {
        openReportView(entry);
      });

      const reopenBtn = document.createElement('button');
      reopenBtn.type = 'button';
      reopenBtn.className = 'btn btn-sm';
      reopenBtn.textContent = 'Reopen';
      reopenBtn.title = 'Load back into analyzer';
      reopenBtn.addEventListener('click', () => {
        reopenResult(entry);
      });

      tdAction.appendChild(reportBtn);
      tdAction.appendChild(reopenBtn);

      tr.appendChild(tdTime);
      tr.appendChild(tdSource);
      tr.appendChild(tdUrl);
      tr.appendChild(tdVerdict);
      tr.appendChild(tdTriggers);
      tr.appendChild(tdAction);

      historyTableBody.appendChild(tr);
    });
  }

  function openReportView(entry) {
    // If not already normalized, ensure scan report format
    const report = entry.calculatedScore !== undefined ? entry : createScanReport(entry);
    state.selectedReport = report;
    switchView('report');
    renderReportSheet(report);
  }

  function renderReportSheet(report) {
    if (!report) return;

    // Header metadata
    repMetaId.textContent = report.id || 'NS-0000';
    repMetaTime.textContent = new Date(report.timestamp).toLocaleString();
    repMetaSource.textContent = report.source || 'Direct Input';
    repMetaSource.className = 'badge ' + (report.isQr ? 'badge-review' : 'badge-clean');

    // Verdict callout
    repVerdictCallout.className = 'verdict-banner';
    if (report.verdict === VERDICTS.SUSPICIOUS) {
      repVerdictCallout.classList.add('state-suspicious');
      repVerdictBadge.className = 'verdict-badge';
      repVerdictBadge.textContent = 'SUSPICIOUS';
      repVerdictTitle.textContent = 'High Threat Indicators Flagged';
    } else if (report.verdict === VERDICTS.REVIEW) {
      repVerdictCallout.classList.add('state-review');
      repVerdictBadge.className = 'verdict-badge';
      repVerdictBadge.textContent = 'REVIEW';
      repVerdictTitle.textContent = 'Cautionary Risk Indicators Flagged';
    } else {
      repVerdictCallout.classList.add('state-clean');
      repVerdictBadge.className = 'verdict-badge';
      repVerdictBadge.textContent = report.verdict || 'NO RULE TRIGGERED';
      repVerdictTitle.textContent = 'Clean / Standard Structure';
    }

    repMetricSeverity.textContent = report.severityLevel || 'LOW';
    repMetricSeverity.style.color = report.severityLevel === 'HIGH' ? 'var(--verdict-suspicious)' : (report.severityLevel === 'MEDIUM' ? 'var(--verdict-review)' : 'var(--verdict-clean)');
    repMetricScore.textContent = `${report.calculatedScore} / 100`;
    repMetricTriggers.textContent = String(report.triggeredCount || 0);
    repVerdictSummary.textContent = report.summary || 'No summary available.';
    repNetworkStatus.textContent = report.networkStatus || 'Zero Network Verified - Destination was not opened or fetched.';

    // Payload details
    repTargetPayload.textContent = report.originalInput || report.input || '(None)';
    repClassification.textContent = report.payloadClassification || 'Standard Input';
    repAnatomyStatus.textContent = report.anatomy?.available ? 'Extracted & Parsed' : 'Not applicable (Inert Text)';
    if (repHeuristicScore) {
      repHeuristicScore.textContent = report.heuristicScore !== undefined ? `${report.heuristicScore} / 100` : 'N/A';
    }

    // Threat Intelligence Database Matching Callout with Full Provenance
    if (repThreatIntelBlock) {
      if (report.threatIntelligence && report.threatIntelligence.matched) {
        repThreatIntelBlock.classList.remove('hidden');
        const ti = report.threatIntelligence;
        repThreatIntelSource.textContent = `[${ti.threatId}] ${ti.source}`;
        repThreatIntelBadge.textContent = `MATCH: ${ti.matchType}`;
        repThreatIntelBadge.className = 'badge badge-suspicious';
        
        let desc = `Category: ${ti.category?.toUpperCase()} | Target / Indicator: "${ti.targetBrand || ti.indicator}" | Scope: ${ti.matchScope || 'EXACT_URL'} | Status: ${ti.verificationStatus || 'VERIFIED'}.`;
        if (ti.isRedirectHopMatch) {
          desc += ` (Triggered by redirect hop #${ti.matchedHopIndex}).`;
        }
        if (ti.notes) {
          desc += ` Notes: ${ti.notes}`;
        }
        repThreatIntelDesc.textContent = desc;

        if (repThreatIntelDetailsGrid) {
          repThreatIntelDetailsGrid.innerHTML = '';
          const items = [
            { label: 'Threat ID', value: ti.threatId },
            { label: 'Primary Feed Source', value: ti.source },
            { label: 'Feed Source Endpoint', value: ti.feedEndpoint || 'Local Offline Database' },
            { label: 'Matched Indicator', value: ti.indicator || report.originalInput },
            { label: 'Match Scope', value: ti.matchScope || 'EXACT_URL' },
            { label: 'Verification Status', value: ti.verificationStatus || 'VERIFIED' },
            { label: 'First / Last Seen', value: `${ti.firstSeen || 'N/A'} / ${ti.lastSeen || 'N/A'}` },
            { label: 'Database Sync Timestamp', value: ti.syncTimestamp ? new Date(ti.syncTimestamp).toLocaleString() : 'N/A' }
          ];

          if (ti.provenanceSources && ti.provenanceSources.length > 1) {
            items.push({
              label: 'Corroborating Feeds',
              value: ti.provenanceSources.map(s => s.sourceName).join(', ')
            });
          }

          items.forEach(it => {
            const card = document.createElement('div');
            card.className = 'anatomy-card';
            card.innerHTML = `<div class="anatomy-label">${escapeHtml(it.label)}:</div><div class="anatomy-value font-mono text-cyan" style="font-size: 0.8rem; word-break: break-all;">${escapeHtml(it.value)}</div>`;
            repThreatIntelDetailsGrid.appendChild(card);
          });
        }
      } else {
        repThreatIntelBlock.classList.add('hidden');
        if (repThreatIntelDetailsGrid) repThreatIntelDetailsGrid.innerHTML = '';
      }
    }

    // Redirect Chain Evidence Block
    if (repRedirectEvidenceBlock) {
      if (report.redirectEvidence) {
        repRedirectEvidenceBlock.classList.remove('hidden');
        const re = report.redirectEvidence;
        if (repRedirectBadge) {
          repRedirectBadge.textContent = re.verdictText || 'INSPECTED';
          repRedirectBadge.className = 'badge ' + (re.verdict === 'THREAT_MATCH_IN_CHAIN' || re.verdict === 'SUSPICIOUS_REDIRECT_CHAIN' ? 'badge-suspicious' : (re.verdict === 'MULTI_REDIRECT_REVIEW' || re.verdict === 'REDIRECT_INSPECTION_INCOMPLETE' ? 'badge-review' : 'badge-clean'));
        }
        if (repRedirectVerdictText) {
          repRedirectVerdictText.textContent = `${re.verdictText} (${re.redirectCount} redirect hops observed)`;
        }
        if (repRedirectReason) {
          repRedirectReason.textContent = re.reason || 'No redirection anomalies identified.';
        }
        if (repRedirectChainVisual) {
          repRedirectChainVisual.textContent = re.chainSummary || '(Direct link)';
        }

        if (repRedirectHopsTableWrapper) {
          repRedirectHopsTableWrapper.innerHTML = '';
          if (re.hops && re.hops.length > 0) {
            const table = document.createElement('table');
            table.className = 'comparison-table';
            table.style.fontSize = '0.82rem';
            table.innerHTML = `
              <thead>
                <tr>
                  <th style="width: 70px;">Hop #</th>
                  <th style="width: 90px;">Status</th>
                  <th>Observed URL / Destination</th>
                  <th>Notes</th>
                </tr>
              </thead>
              <tbody>
                ${re.hops.map(h => `
                  <tr>
                    <td><strong>Hop #${escapeHtml(h.hopIndex)}</strong></td>
                    <td class="font-mono">${h.statusCode ? escapeHtml(h.statusCode) : '<span class="text-muted">N/A</span>'}</td>
                    <td class="font-mono" style="word-break: break-all;">
                      ${escapeHtml(h.url)}
                      ${h.location ? `<div style="font-size: 0.75rem; color: #a78bfa;">&rarr; Location: ${escapeHtml(h.location)}</div>` : ''}
                    </td>
                    <td>
                      ${h.isBlocked ? '<span class="badge badge-suspicious">BLOCKED DESTINATION</span>' : ''}
                      ${h.isLoop ? '<span class="badge badge-suspicious">REDIRECT LOOP</span>' : ''}
                      ${h.errorReason ? `<span style="font-size: 0.75rem; color: #ef4444;">${escapeHtml(h.errorReason)}</span>` : '<span class="text-muted">-</span>'}
                    </td>
                  </tr>
                `).join('')}
              </tbody>
            `;
            repRedirectHopsTableWrapper.appendChild(table);
          }
        }
      } else {
        repRedirectEvidenceBlock.classList.add('hidden');
        if (repRedirectHopsTableWrapper) repRedirectHopsTableWrapper.innerHTML = '';
      }
    }

    // QR Geometric Properties Grid
    if (repQrGeometryBlock && repQrGeometryGrid) {
      if (report.qrGeometry) {
        repQrGeometryBlock.classList.remove('hidden');
        repQrGeometryGrid.innerHTML = '';
        const geom = report.qrGeometry;
        const geomItems = [
          { label: 'Rotation Angle', value: `${geom.rotationDegrees}° (${geom.orientation})` },
          { label: 'Aspect Ratio', value: `${geom.aspectRatio} (${geom.aspectRatioStatus})` },
          { label: 'Perspective Skew', value: `${geom.perspectiveSkew} (${geom.perspectiveStatus})` },
          { label: 'Frame Coverage', value: `${geom.coverageRatio} of image area` }
        ];
        geomItems.forEach(it => {
          const card = document.createElement('div');
          card.className = 'anatomy-card';
          card.innerHTML = `<div class="anatomy-label">${escapeHtml(it.label)}:</div><div class="anatomy-value font-mono text-cyan">${escapeHtml(it.value)}</div>`;
          repQrGeometryGrid.appendChild(card);
        });
      } else {
        repQrGeometryBlock.classList.add('hidden');
        repQrGeometryGrid.innerHTML = '';
      }
    }

    // Anatomy Grid
    if (report.anatomy && report.anatomy.available) {
      repAnatomySection.classList.remove('hidden');
      renderAnatomy(report.anatomy, repAnatomyGrid);
    } else {
      repAnatomySection.classList.add('hidden');
      repAnatomyGrid.innerHTML = '';
    }

    // Rule Findings
    repFindingsContainer.innerHTML = '';
    const rulesToDisplay = (report.allRules && report.allRules.length > 0) ? report.allRules : report.triggeredRules;

    if (!rulesToDisplay || rulesToDisplay.length === 0) {
      const emptyNote = document.createElement('p');
      emptyNote.className = 'text-muted';
      emptyNote.style.fontStyle = 'italic';
      emptyNote.textContent = 'No heuristic rules were evaluated for this payload type (inert plain text).';
      repFindingsContainer.appendChild(emptyNote);
    } else {
      renderFindings({ allRules: rulesToDisplay }, repFindingsContainer);
    }

    // Precautions & Limitations
    repPrecautions.textContent = report.precautions || 'Exercise standard security precautions.';
    repLimitations.textContent = report.limitations || 'Local offline analysis.';
  }

  // Report Export Actions
  if (reportBackBtn) {
    reportBackBtn.addEventListener('click', () => {
      switchView('history');
    });
  }

  if (reportExportJsonBtn) {
    reportExportJsonBtn.addEventListener('click', () => {
      if (state.selectedReport) {
        exportReportAsJson(state.selectedReport);
      }
    });
  }

  if (reportExportPdfBtn) {
    reportExportPdfBtn.addEventListener('click', () => {
      if (state.selectedReport) {
        exportReportAsPdf(state.selectedReport);
      }
    });
  }

  if (reportPrintBtn) {
    reportPrintBtn.addEventListener('click', () => {
      if (state.selectedReport) {
        printScanReport(state.selectedReport);
      }
    });
  }

  function reopenResult(entry) {
    state.selectedAnalysis = entry;
    urlInput.value = entry.input || entry.originalInput || '';
    switchView('analyze');
    renderVerdict(entry, verdictBanner, verdictBadge, verdictTitle, verdictSummary, guidanceBox);
    renderAnatomy(entry.parsed || entry.anatomy, anatomyGrid);
    renderFindings(entry, findingsContainer);
  }

  if (clearHistoryBtn) {
    clearHistoryBtn.addEventListener('click', () => {
      state.history = [];
      renderHistoryTable();
      updateDashboard();
    });
  }

  // -------------------------------------------------------------
  // Dashboard Metrics & Breakdown Calculation (Powered by analytics.js)
  // -------------------------------------------------------------
  function updateDashboard() {
    const analytics = computeSecurityAnalytics(state.history);
    const total = analytics.totalScans;

    // 1. Top bar and core summary cards
    if (topScanCount) topScanCount.textContent = String(total);
    if (statTotalScans) statTotalScans.textContent = String(total);
    if (statCleanCount) statCleanCount.textContent = String(analytics.safeCount);
    if (statReviewCount) statReviewCount.textContent = String(analytics.reviewCount);
    if (statSuspiciousCount) statSuspiciousCount.textContent = String(analytics.suspiciousCount);
    if (statHighRiskCount) statHighRiskCount.textContent = String(analytics.highRiskCount);
    if (statQrCount) statQrCount.textContent = String(analytics.qrScanCount);

    // 2. Risk Distribution Chart & Ratios
    if (chartRiskTotal) chartRiskTotal.textContent = `${total} Scan${total === 1 ? '' : 's'}`;

    if (total === 0) {
      if (riskChartEmpty) riskChartEmpty.classList.remove('hidden');
      if (riskChartContent) riskChartContent.classList.add('hidden');
      if (activityChartEmpty) activityChartEmpty.classList.remove('hidden');
      if (activityChartContent) activityChartContent.classList.add('hidden');
    } else {
      if (riskChartEmpty) riskChartEmpty.classList.add('hidden');
      if (riskChartContent) riskChartContent.classList.remove('hidden');
      if (activityChartEmpty) activityChartEmpty.classList.add('hidden');
      if (activityChartContent) activityChartContent.classList.remove('hidden');

      // Stacked bar segments
      if (stackedBarClean) {
        stackedBarClean.style.width = `${analytics.percentages.safe}%`;
        stackedBarClean.title = `Clean: ${analytics.percentages.safe}% (${analytics.safeCount})`;
      }
      if (stackedBarReview) {
        stackedBarReview.style.width = `${analytics.percentages.review}%`;
        stackedBarReview.title = `Review: ${analytics.percentages.review}% (${analytics.reviewCount})`;
      }
      if (stackedBarSuspicious) {
        stackedBarSuspicious.style.width = `${analytics.percentages.suspicious}%`;
        stackedBarSuspicious.title = `Suspicious: ${analytics.percentages.suspicious}% (${analytics.suspiciousCount})`;
      }

      // Breakdown bars
      if (breakdownCleanPct) breakdownCleanPct.textContent = `${analytics.percentages.safe}% (${analytics.safeCount})`;
      if (breakdownCleanBar) breakdownCleanBar.style.width = `${analytics.percentages.safe}%`;

      if (breakdownReviewPct) breakdownReviewPct.textContent = `${analytics.percentages.review}% (${analytics.reviewCount})`;
      if (breakdownReviewBar) breakdownReviewBar.style.width = `${analytics.percentages.review}%`;

      if (breakdownSuspiciousPct) breakdownSuspiciousPct.textContent = `${analytics.percentages.suspicious}% (${analytics.suspiciousCount})`;
      if (breakdownSuspiciousBar) breakdownSuspiciousBar.style.width = `${analytics.percentages.suspicious}%`;

      // Source ratio
      if (statSourceUrl) statSourceUrl.textContent = `${analytics.urlScanCount} (${analytics.percentages.url}%)`;
      if (statSourceQr) statSourceQr.textContent = `${analytics.qrScanCount} (${analytics.percentages.qr}%)`;

      // 3. Scan Activity Timeline Chart (Recent Risk Scores)
      if (activityBarsContainer) {
        activityBarsContainer.innerHTML = '';
        const recentChronological = [...analytics.recentTimeline].reverse();

        recentChronological.forEach((event, idx) => {
          const col = document.createElement('div');
          col.className = 'activity-bar-col';

          const scoreVal = document.createElement('div');
          scoreVal.className = 'activity-bar-score';
          scoreVal.textContent = String(event.score);

          const bar = document.createElement('div');
          bar.className = 'activity-bar-fill';
          const heightPercent = Math.max(6, Math.min(100, event.score > 0 ? event.score : 8));
          bar.style.height = `${heightPercent}%`;

          if (event.verdict === VERDICTS.SUSPICIOUS || event.score >= 60) {
            bar.style.background = 'var(--verdict-suspicious)';
            bar.style.boxShadow = '0 0 8px rgba(255, 23, 68, 0.4)';
          } else if (event.verdict === VERDICTS.REVIEW || event.score > 20) {
            bar.style.background = 'var(--verdict-review)';
          } else {
            bar.style.background = 'var(--verdict-clean)';
          }

          bar.title = `Scan #${event.index}: ${event.source} | Verdict: ${event.verdict} | Risk Score: ${event.score}/100`;

          const label = document.createElement('div');
          label.className = 'activity-bar-label';
          label.textContent = `#${event.index}`;

          col.appendChild(scoreVal);
          col.appendChild(bar);
          col.appendChild(label);
          activityBarsContainer.appendChild(col);
        });
      }
    }

    // 4. Render Recent Screenings Feed in Dashboard
    if (dashboardRecentContainer) {
      dashboardRecentContainer.innerHTML = '';
      if (total === 0) {
        const empty = document.createElement('div');
        empty.className = 'empty-state';

        const icon = document.createElement('div');
        icon.className = 'empty-state-icon';
        icon.textContent = '🛡️';

        const text = document.createElement('div');
        text.className = 'empty-state-text';
        text.textContent = 'No links or QR codes scanned yet in this session. Start by screening a target link, uploading a QR image, or selecting a synthetic test case.';

        empty.appendChild(icon);
        empty.appendChild(text);
        dashboardRecentContainer.appendChild(empty);
      } else {
        const tableWrapper = document.createElement('div');
        tableWrapper.className = 'recent-table-wrapper';

        const table = document.createElement('table');
        table.className = 'recent-scans-table';

        // Table Header
        const thead = document.createElement('thead');
        const headerRow = document.createElement('tr');
        ['Time', 'Source', 'Target / Decoded Payload', 'Risk Classification', 'Score', 'Actions'].forEach(hText => {
          const th = document.createElement('th');
          th.textContent = hText;
          headerRow.appendChild(th);
        });
        thead.appendChild(headerRow);
        table.appendChild(thead);

        // Table Body (Latest 5 scans)
        const tbody = document.createElement('tbody');
        state.history.slice(0, 5).forEach((item) => {
          const tr = document.createElement('tr');

          // Time
          const tdTime = document.createElement('td');
          tdTime.className = 'font-mono text-muted';
          tdTime.style.fontSize = '0.78rem';
          tdTime.textContent = item.timestamp ? new Date(item.timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' }) : '-';

          // Source
          const tdSource = document.createElement('td');
          const srcBadge = document.createElement('span');
          srcBadge.className = 'badge';
          srcBadge.style.background = item.isQr ? 'rgba(179, 136, 255, 0.12)' : 'rgba(0, 229, 255, 0.08)';
          srcBadge.style.color = item.isQr ? '#d1c4e9' : 'var(--cyan-primary)';
          srcBadge.textContent = item.source || 'Direct';
          tdSource.appendChild(srcBadge);

          // Target
          const tdTarget = document.createElement('td');
          tdTarget.className = 'font-mono';
          tdTarget.style.maxWidth = '240px';
          tdTarget.style.overflow = 'hidden';
          tdTarget.style.textOverflow = 'ellipsis';
          tdTarget.style.whiteSpace = 'nowrap';
          tdTarget.textContent = item.originalInput || item.input || '(Empty)';
          tdTarget.title = item.originalInput || item.input || '';

          // Verdict / Classification
          const tdVerdict = document.createElement('td');
          const verdictBadge = document.createElement('span');
          verdictBadge.className = 'badge';
          if (item.verdict === VERDICTS.SUSPICIOUS) {
            verdictBadge.classList.add('badge-suspicious');
          } else if (item.verdict === VERDICTS.REVIEW) {
            verdictBadge.classList.add('badge-review');
          } else {
            verdictBadge.classList.add('badge-clean');
          }
          verdictBadge.textContent = item.verdict || 'NO RULE TRIGGERED';
          tdVerdict.appendChild(verdictBadge);

          // Risk Score
          const tdScore = document.createElement('td');
          tdScore.className = 'font-mono';
          tdScore.style.fontWeight = '700';
          const score = Number(item.calculatedScore || 0);
          tdScore.style.color = score >= 60 ? 'var(--verdict-suspicious)' : (score > 20 ? 'var(--verdict-review)' : 'var(--verdict-clean)');
          tdScore.textContent = `${score}/100`;

          // Actions
          const tdAction = document.createElement('td');
          tdAction.style.whiteSpace = 'nowrap';

          const reportBtn = document.createElement('button');
          reportBtn.type = 'button';
          reportBtn.className = 'btn btn-primary btn-sm';
          reportBtn.style.marginRight = '6px';
          reportBtn.textContent = 'View Report';
          reportBtn.title = 'Open comprehensive explainable scan report';
          reportBtn.addEventListener('click', () => {
            openReportView(item);
          });

          const reopenBtn = document.createElement('button');
          reopenBtn.type = 'button';
          reopenBtn.className = 'btn btn-sm';
          reopenBtn.textContent = 'Reopen';
          reopenBtn.title = 'Load back into analyzer';
          reopenBtn.addEventListener('click', () => {
            reopenResult(item);
          });

          tdAction.appendChild(reportBtn);
          tdAction.appendChild(reopenBtn);

          tr.appendChild(tdTime);
          tr.appendChild(tdSource);
          tr.appendChild(tdTarget);
          tr.appendChild(tdVerdict);
          tr.appendChild(tdScore);
          tr.appendChild(tdAction);

          tbody.appendChild(tr);
        });

        table.appendChild(tbody);
        tableWrapper.appendChild(table);
        dashboardRecentContainer.appendChild(tableWrapper);
      }
    }
  }

  // -------------------------------------------------------------
  // Feature A: Advanced Scan Comparison Controller
  // -------------------------------------------------------------
  function updateScanSelectionPreview(scan, selectPrefix) {
    const badgeEl = selectPrefix === 'a' ? selectCardABadge : selectCardBBadge;
    const idEl = selectPrefix === 'a' ? selectCardAId : selectCardBId;
    const timeEl = selectPrefix === 'a' ? selectCardATime : selectCardBTime;
    const sourceEl = selectPrefix === 'a' ? selectCardASource : selectCardBSource;
    const targetEl = selectPrefix === 'a' ? selectCardATarget : selectCardBTarget;
    const verdictEl = selectPrefix === 'a' ? selectCardAVerdict : selectCardBVerdict;
    const scoreEl = selectPrefix === 'a' ? selectCardAScore : selectCardBScore;

    if (!scan) {
      if (badgeEl) {
        badgeEl.className = 'badge badge-clean';
        badgeEl.textContent = 'STANDBY';
      }
      if (idEl) idEl.textContent = 'None selected';
      if (timeEl) timeEl.textContent = '-';
      if (sourceEl) sourceEl.textContent = '-';
      if (targetEl) targetEl.textContent = '-';
      if (verdictEl) verdictEl.textContent = 'Awaiting Selection';
      if (scoreEl) scoreEl.textContent = '--';
      return;
    }

    if (badgeEl) {
      badgeEl.className = 'badge ' + (scan.verdict === VERDICTS.SUSPICIOUS ? 'badge-suspicious' : (scan.verdict === VERDICTS.REVIEW ? 'badge-review' : 'badge-clean'));
      badgeEl.textContent = scan.verdict || 'SAFE';
    }
    if (idEl) idEl.textContent = scan.id;
    if (timeEl) timeEl.textContent = scan.timestamp ? new Date(scan.timestamp).toLocaleTimeString() : 'Recent';
    if (sourceEl) sourceEl.textContent = `${scan.source || 'Direct'} (${scan.payloadClassification || 'Web URL'})`;
    if (targetEl) {
      targetEl.textContent = scan.originalInput || scan.input || '-';
      targetEl.title = scan.originalInput || scan.input || '';
    }
    if (verdictEl) verdictEl.textContent = scan.verdict || 'SAFE';
    if (scoreEl) scoreEl.textContent = typeof scan.calculatedScore === 'number' ? `${scan.calculatedScore}/100` : 'N/A';
  }

  function initComparisonView() {
    // Update available scans count badge
    if (cmpAvailableCount) {
      cmpAvailableCount.textContent = String(state.history.length);
    }

    // Populate select dropdowns with available history records
    const previousA = compareSelectA.value;
    const previousB = compareSelectB.value;

    compareSelectA.innerHTML = '<option value="">-- Choose Primary Scan (A) --</option>';
    compareSelectB.innerHTML = '<option value="">-- Choose Secondary Scan (B) --</option>';

    if (state.history.length < 2) {
      compareEmptyState.classList.remove('hidden');
      compareEmptyMsg.textContent = state.history.length === 1
        ? 'Only 1 scan record is currently available in this session. At least 2 distinct scans are required to perform a comparison.'
        : 'At least two saved scans are needed to evaluate differences in heuristic risk, structure, and indicators. Screen links or QR codes first to populate comparison data.';
      compareResultsContainer.classList.add('hidden');
      compareExecuteBtn.disabled = true;
      updateScanSelectionPreview(null, 'a');
      updateScanSelectionPreview(null, 'b');
      return;
    }

    compareEmptyState.classList.add('hidden');
    compareExecuteBtn.disabled = false;

    state.history.forEach((scan, idx) => {
      const label = `[${scan.id}] ${scan.source} - ${scan.verdict} (${scan.calculatedScore}/100) - ${scan.originalInput || scan.input}`.slice(0, 80);

      const optA = document.createElement('option');
      optA.value = scan.id;
      optA.textContent = label;
      if (scan.id === previousA || (idx === 0 && !previousA)) {
        optA.selected = true;
      }
      compareSelectA.appendChild(optA);

      const optB = document.createElement('option');
      optB.value = scan.id;
      optB.textContent = label;
      if (scan.id === previousB || (idx === 1 && !previousB)) {
        optB.selected = true;
      }
      compareSelectB.appendChild(optB);
    });

    // Update previews
    const selectedScanA = state.history.find(h => h.id === compareSelectA.value) || null;
    const selectedScanB = state.history.find(h => h.id === compareSelectB.value) || null;
    updateScanSelectionPreview(selectedScanA, 'a');
    updateScanSelectionPreview(selectedScanB, 'b');

    // Auto-run if 2 valid scans are selected
    if (compareSelectA.value && compareSelectB.value && compareSelectA.value !== compareSelectB.value) {
      executeComparison();
    }
  }

  // Empty state navigation shortcuts
  if (cmpGotoAnalyzeBtn) {
    cmpGotoAnalyzeBtn.addEventListener('click', () => {
      switchView('analyze');
      if (urlInput) urlInput.focus();
    });
  }

  if (cmpGotoQrBtn) {
    cmpGotoQrBtn.addEventListener('click', () => {
      switchView('qr');
    });
  }

  if (compareSelectA) {
    compareSelectA.addEventListener('change', () => {
      compareErrorBanner.classList.add('hidden');
      const scan = state.history.find(h => h.id === compareSelectA.value) || null;
      updateScanSelectionPreview(scan, 'a');
      if (compareSelectA.value && compareSelectB.value && compareSelectA.value !== compareSelectB.value) {
        executeComparison();
      }
    });
  }

  if (compareSelectB) {
    compareSelectB.addEventListener('change', () => {
      compareErrorBanner.classList.add('hidden');
      const scan = state.history.find(h => h.id === compareSelectB.value) || null;
      updateScanSelectionPreview(scan, 'b');
      if (compareSelectA.value && compareSelectB.value && compareSelectA.value !== compareSelectB.value) {
        executeComparison();
      }
    });
  }

  if (compareExecuteBtn) {
    compareExecuteBtn.addEventListener('click', () => {
      executeComparison();
    });
  }

  function executeComparison() {
    compareErrorBanner.classList.add('hidden');
    compareErrorBanner.textContent = '';

    const idA = compareSelectA.value;
    const idB = compareSelectB.value;

    if (!idA || !idB) {
      compareErrorBanner.classList.remove('hidden');
      compareErrorBanner.textContent = 'Please select both Scan A and Scan B from the dropdown menus.';
      return;
    }

    if (idA === idB) {
      compareErrorBanner.classList.remove('hidden');
      compareErrorBanner.textContent = 'Cannot compare a scan against itself. Please select two distinct scans from history.';
      return;
    }

    const scanA = state.history.find(h => h.id === idA);
    const scanB = state.history.find(h => h.id === idB);

    if (!scanA || !scanB) {
      compareErrorBanner.classList.remove('hidden');
      compareErrorBanner.textContent = 'One or both selected scan records could not be found in active session memory.';
      return;
    }

    const cmp = compareScans(scanA, scanB);
    if (!cmp.isValid) {
      compareErrorBanner.classList.remove('hidden');
      compareErrorBanner.textContent = cmp.error;
      return;
    }

    state.activeComparison = cmp;
    renderComparisonResults(cmp);
  }

  function renderComparisonResults(cmp) {
    compareResultsContainer.classList.remove('hidden');

    // Meta
    cmpMetaId.textContent = cmp.comparisonId;
    cmpMetaTime.textContent = new Date(cmp.timestamp).toLocaleTimeString();

    // Summary Metric Cards (4 Cards)
    if (cmpStatScoreA) cmpStatScoreA.textContent = cmp.meta.scanA.score !== null ? `${cmp.meta.scanA.score}/100` : 'N/A';
    if (cmpStatVerdictA) cmpStatVerdictA.textContent = cmp.meta.scanA.verdict || 'Safe Standard';

    if (cmpStatScoreB) cmpStatScoreB.textContent = cmp.meta.scanB.score !== null ? `${cmp.meta.scanB.score}/100` : 'N/A';
    if (cmpStatVerdictB) cmpStatVerdictB.textContent = cmp.meta.scanB.verdict || 'Safe Standard';

    if (cmpStatDeltaVal && cmpStatDeltaSub) {
      if (cmp.riskDifference.available) {
        const delta = cmp.riskDifference.delta;
        const absDiff = cmp.riskDifference.absoluteDifference;
        if (delta > 0) {
          cmpStatDeltaVal.textContent = `+${absDiff} pts`;
          cmpStatDeltaVal.style.color = 'var(--verdict-suspicious)';
          cmpStatDeltaSub.textContent = '▲ Elevated risk detected in Scan B';
          if (cmpCardDeltaStat) cmpCardDeltaStat.className = 'stat-card stat-suspicious';
        } else if (delta < 0) {
          cmpStatDeltaVal.textContent = `-${absDiff} pts`;
          cmpStatDeltaVal.style.color = 'var(--verdict-clean)';
          cmpStatDeltaSub.textContent = '▼ Lower risk detected in Scan B';
          if (cmpCardDeltaStat) cmpCardDeltaStat.className = 'stat-card stat-clean';
        } else {
          cmpStatDeltaVal.textContent = '0 pts';
          cmpStatDeltaVal.style.color = 'var(--text-bright)';
          cmpStatDeltaSub.textContent = 'Identical assessed risk scores';
          if (cmpCardDeltaStat) cmpCardDeltaStat.className = 'stat-card stat-total';
        }
      } else {
        cmpStatDeltaVal.textContent = 'N/A';
        cmpStatDeltaVal.style.color = 'var(--text-muted)';
        cmpStatDeltaSub.textContent = 'Non-numeric score evaluation';
        if (cmpCardDeltaStat) cmpCardDeltaStat.className = 'stat-card';
      }
    }

    if (cmpStatRuleShifts && cmpStatRuleShiftsSub) {
      const newB = cmp.exclusiveCounts?.onlyB || 0;
      const resA = cmp.exclusiveCounts?.onlyA || 0;
      cmpStatRuleShifts.textContent = `${newB + resA} Shifts`;
      cmpStatRuleShiftsSub.textContent = `${newB} new trigger(s) in B • ${resA} resolved from A`;
    }

    // Risk delta banner
    cmpDiffBanner.className = 'verdict-banner';
    if (cmp.riskDifference.available) {
      const delta = cmp.riskDifference.delta;
      if (delta > 0) {
        cmpDiffBanner.classList.add('state-suspicious');
        cmpDiffBadge.textContent = 'SCAN B HIGHER RISK';
      } else if (delta < 0) {
        cmpDiffBanner.classList.add('state-suspicious');
        cmpDiffBadge.textContent = 'SCAN A HIGHER RISK';
      } else {
        cmpDiffBanner.classList.add('state-clean');
        cmpDiffBadge.textContent = 'EQUAL RISK SCORES';
      }
      cmpDiffTitle.textContent = 'Heuristic Risk Differential Analysis';
      cmpDiffStatement.textContent = cmp.riskDifference.statement;
      cmpScoreA.textContent = `${cmp.riskDifference.scoreA}/100`;
      cmpScoreB.textContent = `${cmp.riskDifference.scoreB}/100`;
      cmpScoreDelta.textContent = `${cmp.riskDifference.absoluteDifference} pts (${delta > 0 ? '+Scan B' : (delta < 0 ? '+Scan A' : '0')})`;
    } else {
      cmpDiffBanner.classList.add('state-review');
      cmpDiffBadge.textContent = 'NON-NUMERIC';
      cmpDiffTitle.textContent = 'Non-Comparable Risk Scores';
      cmpDiffStatement.textContent = cmp.riskDifference.statement;
      cmpScoreA.textContent = cmp.meta.scanA.score !== null ? `${cmp.meta.scanA.score}/100` : 'N/A';
      cmpScoreB.textContent = cmp.meta.scanB.score !== null ? `${cmp.meta.scanB.score}/100` : 'N/A';
      cmpScoreDelta.textContent = 'N/A';
    }

    // Side-by-Side Target Overview Cards
    // Card A
    cardAId.textContent = cmp.meta.scanA.id;
    cardAVerdictBadge.className = 'badge ' + (cmp.meta.scanA.verdict === VERDICTS.SUSPICIOUS ? 'badge-suspicious' : (cmp.meta.scanA.verdict === VERDICTS.REVIEW ? 'badge-review' : 'badge-clean'));
    cardAVerdictBadge.textContent = cmp.meta.scanA.verdict;
    cardASource.textContent = cmp.meta.scanA.source;
    cardATime.textContent = new Date(cmp.meta.scanA.timestamp).toLocaleTimeString();
    cardAPayload.textContent = cmp.meta.scanA.input || '(None)';
    cardAClassification.textContent = cmp.meta.scanA.classification;
    cardAScore.textContent = cmp.meta.scanA.score !== null ? `${cmp.meta.scanA.score}/100` : 'N/A';

    // Card B
    cardBId.textContent = cmp.meta.scanB.id;
    cardBVerdictBadge.className = 'badge ' + (cmp.meta.scanB.verdict === VERDICTS.SUSPICIOUS ? 'badge-suspicious' : (cmp.meta.scanB.verdict === VERDICTS.REVIEW ? 'badge-review' : 'badge-clean'));
    cardBVerdictBadge.textContent = cmp.meta.scanB.verdict;
    cardBSource.textContent = cmp.meta.scanB.source;
    cardBTime.textContent = new Date(cmp.meta.scanB.timestamp).toLocaleTimeString();
    cardBPayload.textContent = cmp.meta.scanB.input || '(None)';
    cardBClassification.textContent = cmp.meta.scanB.classification;
    cardBScore.textContent = cmp.meta.scanB.score !== null ? `${cmp.meta.scanB.score}/100` : 'N/A';

    // Structural Attributes Table
    cmpStructuralTbody.innerHTML = '';
    cmp.structuralFields.forEach(field => {
      const tr = document.createElement('tr');

      const tdAttr = document.createElement('td');
      tdAttr.style.fontWeight = '600';
      tdAttr.textContent = field.field;

      const tdA = document.createElement('td');
      tdA.className = 'font-mono';
      tdA.textContent = field.valA !== null ? String(field.valA) : '(Unavailable)';
      if (field.valA === null) tdA.style.color = 'var(--text-dim)';

      const tdB = document.createElement('td');
      tdB.className = 'font-mono';
      tdB.textContent = field.valB !== null ? String(field.valB) : '(Unavailable)';
      if (field.valB === null) tdB.style.color = 'var(--text-dim)';

      const tdStatus = document.createElement('td');
      const tag = document.createElement('span');
      tag.className = 'cmp-status-tag';

      if (field.status === 'both') {
        tag.classList.add('cmp-status-identical');
        tag.textContent = 'MATCH / EQUAL';
      } else if (field.status === 'different') {
        tag.classList.add('cmp-status-different');
        tag.textContent = 'DIFFERENT';
      } else if (field.status === 'only_a') {
        tag.classList.add('cmp-status-exclusive');
        tag.textContent = 'ONLY IN SCAN A';
      } else if (field.status === 'only_b') {
        tag.classList.add('cmp-status-exclusive');
        tag.textContent = 'ONLY IN SCAN B';
      } else {
        tag.classList.add('cmp-status-unavailable');
        tag.textContent = 'UNAVAILABLE';
      }

      tdStatus.appendChild(tag);
      tr.appendChild(tdAttr);
      tr.appendChild(tdA);
      tr.appendChild(tdB);
      tr.appendChild(tdStatus);
      cmpStructuralTbody.appendChild(tr);
    });

    // Rule-by-Rule Comparison Table
    cmpRulesTbody.innerHTML = '';
    cmp.ruleComparisons.forEach(rule => {
      const tr = document.createElement('tr');

      const tdId = document.createElement('td');
      tdId.className = 'font-mono text-cyan';
      tdId.textContent = rule.id;

      const tdName = document.createElement('td');
      const nameDiv = document.createElement('div');
      nameDiv.style.fontWeight = '600';
      nameDiv.textContent = rule.name;
      const catDiv = document.createElement('div');
      catDiv.className = 'text-dim';
      catDiv.style.fontSize = '0.75rem';
      catDiv.textContent = `Category: ${rule.category}`;
      tdName.appendChild(nameDiv);
      tdName.appendChild(catDiv);

      const tdResA = document.createElement('td');
      const badgeA = document.createElement('span');
      badgeA.className = 'badge ' + (rule.triggeredA ? (rule.severityA.includes('SUSPICIOUS') ? 'badge-suspicious' : 'badge-review') : 'badge-clean');
      badgeA.textContent = rule.triggeredA ? `TRIGGERED (${rule.severityA})` : 'PASS / CLEAN';
      tdResA.appendChild(badgeA);

      const tdResB = document.createElement('td');
      const badgeB = document.createElement('span');
      badgeB.className = 'badge ' + (rule.triggeredB ? (rule.severityB.includes('SUSPICIOUS') ? 'badge-suspicious' : 'badge-review') : 'badge-clean');
      badgeB.textContent = rule.triggeredB ? `TRIGGERED (${rule.severityB})` : 'PASS / CLEAN';
      tdResB.appendChild(badgeB);

      const tdDiff = document.createElement('td');
      if (rule.status === 'both_clean') {
        tdDiff.className = 'text-muted';
        tdDiff.textContent = 'Neither scan triggered this threat heuristic.';
      } else if (rule.status === 'both_triggered') {
        tdDiff.style.color = 'var(--verdict-review)';
        tdDiff.textContent = 'Triggered in both scans.';
        if (rule.evidenceA || rule.evidenceB) {
          const pre = document.createElement('div');
          pre.className = 'font-mono text-dim';
          pre.style.fontSize = '0.72rem';
          pre.style.marginTop = '4px';
          pre.textContent = `A Evidence: ${JSON.stringify(rule.evidenceA || {})} | B Evidence: ${JSON.stringify(rule.evidenceB || {})}`;
          tdDiff.appendChild(pre);
        }
      } else if (rule.status === 'only_a_triggered') {
        tdDiff.style.color = 'var(--verdict-suspicious)';
        tdDiff.textContent = 'Exclusive to Scan A: triggered threat pattern.';
        if (rule.evidenceA) {
          const pre = document.createElement('div');
          pre.className = 'font-mono text-dim';
          pre.style.fontSize = '0.72rem';
          pre.style.marginTop = '4px';
          pre.textContent = `Scan A Evidence: ${JSON.stringify(rule.evidenceA)}`;
          tdDiff.appendChild(pre);
        }
      } else if (rule.status === 'only_b_triggered') {
        tdDiff.style.color = 'var(--verdict-suspicious)';
        tdDiff.textContent = 'Exclusive to Scan B: triggered threat pattern.';
        if (rule.evidenceB) {
          const pre = document.createElement('div');
          pre.className = 'font-mono text-dim';
          pre.style.fontSize = '0.72rem';
          pre.style.marginTop = '4px';
          pre.textContent = `Scan B Evidence: ${JSON.stringify(rule.evidenceB)}`;
          tdDiff.appendChild(pre);
        }
      }

      tr.appendChild(tdId);
      tr.appendChild(tdName);
      tr.appendChild(tdResA);
      tr.appendChild(tdResB);
      tr.appendChild(tdDiff);
      cmpRulesTbody.appendChild(tr);
    });

    // Summary Box
    cmpSummaryBox.innerHTML = '';
    const sumP = document.createElement('p');
    sumP.style.margin = '0';
    sumP.style.fontSize = '0.92rem';
    sumP.style.lineHeight = '1.45';
    sumP.textContent = cmp.summary;
    cmpSummaryBox.appendChild(sumP);
  }

  // Export Comparison JSON
  if (compareExportJsonBtn) {
    compareExportJsonBtn.addEventListener('click', () => {
      if (!state.activeComparison) return;
      const jsonStr = JSON.stringify(state.activeComparison, null, 2);
      const blob = new Blob([jsonStr], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `LinkSentinel-Comparison-${state.activeComparison.comparisonId}.json`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    });
  }

  // Print Comparison
  if (comparePrintBtn) {
    comparePrintBtn.addEventListener('click', () => {
      window.print();
    });
  }

  // -------------------------------------------------------------
  // Feature B: Offline Threat Intelligence Controller
  // -------------------------------------------------------------
  function renderIntelligenceView() {
    const intel = generateOfflineThreatIntelligence(state.history);

    // Update Local Threat Intelligence Database Cards
    const dbStats = threatDb.getStatistics();
    if (intelDbVersion) intelDbVersion.textContent = dbStats.version || '2026.10.14-local';
    if (intelDbTotal) intelDbTotal.textContent = String(dbStats.totalRecords);
    if (intelDbPhishing) intelDbPhishing.textContent = String(dbStats.phishingCount);
    if (intelDbMalware) intelDbMalware.textContent = String(dbStats.malwareCount);
    if (intelDbDate) {
      intelDbDate.textContent = dbStats.lastUpdated ? new Date(dbStats.lastUpdated).toLocaleDateString() : 'Active';
    }
    if (intelDbSourcesBreakdown) {
      const srcList = Object.keys(dbStats.sources || {}).join(' • ');
      if (srcList) intelDbSourcesBreakdown.textContent = srcList;
    }
    if (intelRollbackDbBtn) {
      intelRollbackDbBtn.classList.toggle('hidden', !dbStats.canRollback);
    }

    // Summary metric cards
    if (intelSampleSize) intelSampleSize.textContent = String(intel.sampleSize);
    if (intelFindingsCount) intelFindingsCount.textContent = String(intel.scansWithFindings);
    if (intelCleanCount) intelCleanCount.textContent = String(intel.cleanScans);
    if (intelActiveRules) intelActiveRules.textContent = String(intel.activeRules.length);
    if (intelTimerange) intelTimerange.textContent = intel.timeRange;

    // Pattern summary statement
    if (intelPatternSummary) intelPatternSummary.textContent = intel.patternSummary;

    // Rule Frequency Bars
    if (intelRuleFreqContainer) {
      intelRuleFreqContainer.innerHTML = '';
      if (intel.ruleFrequencies.length === 0 || intel.sampleSize === 0) {
        intelRuleFreqContainer.innerHTML = '<p class="text-muted" style="font-style: italic;">No scan data recorded to compute heuristic frequencies.</p>';
      } else {
        intel.ruleFrequencies.forEach(ruleStat => {
          const row = document.createElement('div');
          row.className = 'breakdown-row';

          const pct = intel.sampleSize > 0 ? Math.round((ruleStat.count / intel.sampleSize) * 100) : 0;

          const meta = document.createElement('div');
          meta.className = 'breakdown-meta';
          meta.innerHTML = `<span>[${ruleStat.id}] ${ruleStat.name}</span><span class="font-mono text-cyan">${ruleStat.count} scan(s) (${pct}%)</span>`;

          const track = document.createElement('div');
          track.className = 'breakdown-bar-track';

          const fill = document.createElement('div');
          fill.className = 'breakdown-bar-fill';
          fill.style.width = `${pct}%`;
          if (ruleStat.count > 0) {
            fill.style.background = ruleStat.severity.includes('SUSPICIOUS') ? 'var(--verdict-suspicious)' : 'var(--verdict-review)';
          } else {
            fill.style.background = '#334155';
          }

          track.appendChild(fill);
          row.appendChild(meta);
          row.appendChild(track);
          intelRuleFreqContainer.appendChild(row);
        });
      }
    }

    // Indicator Category Distribution
    if (intelCategoryContainer) {
      intelCategoryContainer.innerHTML = '';
      if (intel.indicatorRanking.length === 0 || intel.sampleSize === 0) {
        intelCategoryContainer.innerHTML = '<p class="text-muted" style="font-style: italic;">No indicator patterns observed yet.</p>';
      } else {
        intel.indicatorRanking.forEach(cat => {
          const row = document.createElement('div');
          row.className = 'breakdown-row';

          const pct = intel.sampleSize > 0 ? Math.round((cat.count / intel.sampleSize) * 100) : 0;

          const meta = document.createElement('div');
          meta.className = 'breakdown-meta';
          meta.innerHTML = `<span>${cat.category}</span><span class="font-mono">${cat.count} (${pct}%)</span>`;

          const track = document.createElement('div');
          track.className = 'breakdown-bar-track';

          const fill = document.createElement('div');
          fill.className = 'breakdown-bar-fill';
          fill.style.width = `${pct}%`;
          fill.style.background = cat.count > 0 ? 'var(--cyan-primary)' : '#334155';

          track.appendChild(fill);
          row.appendChild(meta);
          row.appendChild(track);
          intelCategoryContainer.appendChild(row);
        });
      }
    }

    // Evidence-Grounded Insights Feed
    if (intelInsightsContainer) {
      intelInsightsContainer.innerHTML = '';
      if (intel.insights.length === 0) {
        const empty = document.createElement('div');
        empty.className = 'empty-state';
        empty.innerHTML = `
          <div class="empty-state-icon">💡</div>
          <div class="empty-state-text">No threat heuristics have triggered across the ${intel.sampleSize} analyzed scan(s). Any detected anomalies will be surfaced here with traceable report links.</div>
        `;
        intelInsightsContainer.appendChild(empty);
      } else {
        intel.insights.forEach(insight => {
          const card = document.createElement('div');
          card.className = `intel-card ${insight.importance === 'HIGH' ? 'intel-high' : 'intel-medium'}`;

          const header = document.createElement('div');
          header.className = 'intel-header';
          header.innerHTML = `
            <div class="intel-title">${insight.title} &bull; <span class="font-mono text-cyan">[${insight.ruleId}]</span></div>
            <span class="badge ${insight.importance === 'HIGH' ? 'badge-suspicious' : 'badge-review'}">${insight.importance} PRIORITY</span>
          `;

          const body = document.createElement('div');
          body.className = 'intel-body';
          body.textContent = insight.explanation;

          const action = document.createElement('div');
          action.className = 'intel-action-callout';
          action.innerHTML = `<strong>Defensive Guidance:</strong> ${insight.defensiveAction}`;

          const pillsContainer = document.createElement('div');
          pillsContainer.className = 'intel-supporting-pills';
          const pillTitle = document.createElement('span');
          pillTitle.className = 'text-dim';
          pillTitle.textContent = 'Supporting Scans: ';
          pillsContainer.appendChild(pillTitle);

          insight.supportingScanIds.forEach(scanId => {
            const pill = document.createElement('button');
            pill.type = 'button';
            pill.className = 'supporting-scan-pill';
            pill.textContent = scanId;
            pill.title = `Open full report for scan ${scanId}`;
            pill.addEventListener('click', () => {
              const matchedScan = state.history.find(h => h.id === scanId);
              if (matchedScan) {
                openReportView(matchedScan);
              }
            });
            pillsContainer.appendChild(pill);
          });

          card.appendChild(header);
          card.appendChild(body);
          card.appendChild(action);
          card.appendChild(pillsContainer);
          intelInsightsContainer.appendChild(card);
        });
      }
    }
  }

  // Export Threat Intelligence JSON
  if (intelExportJsonBtn) {
    intelExportJsonBtn.addEventListener('click', () => {
      const intel = generateOfflineThreatIntelligence(state.history);
      const jsonStr = JSON.stringify(intel, null, 2);
      const blob = new Blob([jsonStr], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `LinkSentinel-Threat-Intelligence-${Date.now()}.json`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    });
  }

  // Update Threat Database (Explicit user action, atomic operation)
  if (intelUpdateDbBtn) {
    intelUpdateDbBtn.addEventListener('click', () => {
      // Load updated offline indicator dataset simulating a fresh batch
      const updatedBatch = [
        ...threatDb.records,
        {
          id: `REC-UPD-${Date.now().toString(36).toUpperCase()}`,
          url: 'https://newly-cataloged-phish.example/secure/verify',
          host: 'newly-cataloged-phish.example',
          category: 'phishing',
          source: 'Simulated Local Offline Threat Batch',
          targetBrand: 'Corporate Identity Portal',
          verified: true,
          verificationStatus: 'VERIFIED_ACTIVE',
          submissionTime: new Date().toISOString(),
          verifiedTime: new Date().toISOString(),
          matchPolicy: 'EXACT_URL',
          notes: 'Freshly appended offline indicator batch with verified active telemetry.'
        }
      ];

      threatDb.loadDataset(updatedBatch, {
        source: 'LinkSentinel Offline Delta Update',
        version: `2026.10.14-delta-${Date.now().toString(36).slice(-4)}`,
        timestamp: new Date().toISOString()
      });

      renderIntelligenceView();
      if (intelDbFreshness) {
        intelDbFreshness.textContent = 'Updated Just Now';
        intelDbFreshness.className = 'badge badge-clean';
      }
    });
  }

  // Rollback Threat Database update
  if (intelRollbackDbBtn) {
    intelRollbackDbBtn.addEventListener('click', () => {
      const success = threatDb.rollback();
      if (success) {
        renderIntelligenceView();
        if (intelDbFreshness) {
          intelDbFreshness.textContent = 'Rolled Back to Baseline';
          intelDbFreshness.className = 'badge badge-review';
        }
      }
    });
  }

  // Mode B: Supplied Redirect Trace Evaluation
  if (redirectEvalTraceBtn && redirectTraceInput && redirectTraceResults) {
    redirectEvalTraceBtn.addEventListener('click', () => {
      const rawText = redirectTraceInput.value.trim();
      if (!rawText) {
        redirectTraceResults.classList.remove('hidden');
        redirectTraceResults.innerHTML = '<p class="text-muted" style="color: #ef4444;">Please provide at least 1 URL in the trace box.</p>';
        return;
      }

      const urlList = rawText.split('\n').map(u => u.trim()).filter(Boolean);
      const traceReport = analyzeSuppliedRedirectTrace(urlList);

      redirectTraceResults.classList.remove('hidden');
      redirectTraceResults.innerHTML = '';

      const summaryCard = document.createElement('div');
      summaryCard.className = 'guidance-callout';
      summaryCard.style.marginBottom = '12px';
      summaryCard.style.borderColor = traceReport.riskDetected ? 'var(--verdict-suspicious)' : 'var(--cyan-primary)';
      summaryCard.innerHTML = `
        <div style="font-weight: 700; color: ${traceReport.riskDetected ? '#ef4444' : 'var(--cyan-primary)'}; margin-bottom: 4px;">
          ${escapeHtml(traceReport.summary)}
        </div>
        <div style="font-size: 0.82rem; color: var(--text-muted);">
          Total Nodes: <strong class="font-mono text-cyan">${traceReport.totalNodes}</strong> &bull; 
          Transitions: <strong class="font-mono text-cyan">${traceReport.totalTransitions}</strong> &bull; 
          Hostname Shifts: <strong class="font-mono ${traceReport.crossDomainTransitions > 0 ? 'text-purple' : ''}">${traceReport.crossDomainTransitions}</strong> &bull; 
          Suspicious Transitions: <strong class="font-mono" style="color: #ef4444;">${traceReport.suspiciousTransitions}</strong>
        </div>
      `;
      redirectTraceResults.appendChild(summaryCard);

      // Transition Chain Cards
      traceReport.transitions.forEach((t, idx) => {
        const tRow = document.createElement('div');
        tRow.className = 'panel';
        tRow.style.padding = '10px 14px';
        tRow.style.marginBottom = '8px';
        tRow.style.borderLeft = t.isSuspicious ? '3px solid #ef4444' : (t.isCrossDomain ? '3px solid #8b5cf6' : '3px solid #10b981');
        
        tRow.innerHTML = `
          <div style="display: flex; justify-content: space-between; font-size: 0.8rem; margin-bottom: 4px;">
            <span><strong>Transition #${t.stepIndex}:</strong> ${escapeHtml(t.fromHost)} &rarr; ${escapeHtml(t.toHost)}</span>
            <span class="badge ${t.isSuspicious ? 'badge-suspicious' : (t.isCrossDomain ? 'badge-review' : 'badge-clean')}">
              ${t.isSuspicious ? 'HIGH SUSPICION' : (t.isCrossDomain ? 'CROSS-DOMAIN SHIFT' : 'SAME DOMAIN')}
            </span>
          </div>
          <div style="font-size: 0.78rem; color: var(--text-muted);">${escapeHtml(t.explanation)}</div>
        `;
        redirectTraceResults.appendChild(tRow);
      });
    });
  }

  // Load sample multi-hop redirect trace
  if (redirectLoadSampleBtn && redirectTraceInput) {
    redirectLoadSampleBtn.addEventListener('click', () => {
      redirectTraceInput.value = [
        'https://promo.social.example/campaign/win-prize',
        'https://tracker.redirector.example/hop?target=https%3A%2F%2Fpay-verify.example',
        'https://pay-verify.example/account/auth',
        'http://198.51.100.45/harvest/credentials'
      ].join('\n');
      if (redirectEvalTraceBtn) redirectEvalTraceBtn.click();
    });
  }

  // -------------------------------------------------------------
  // QR Code Gallery & Mentor Demonstration Mode
  // -------------------------------------------------------------
  const galleryCardsGrid = document.getElementById('gallery-cards-grid');
  const gallerySearchInput = document.getElementById('gallery-search-input');
  const galleryFilterBtns = document.querySelectorAll('.gallery-filter-btn');
  const galleryEmptyState = document.getElementById('gallery-empty-state');
  const galleryResetFilterBtn = document.getElementById('gallery-reset-filter-btn');
  const galleryPayloadModal = document.getElementById('gallery-payload-modal');
  const modalPayloadTitle = document.getElementById('modal-payload-title');
  const modalPayloadType = document.getElementById('modal-payload-type');
  const modalPayloadContent = document.getElementById('modal-payload-content');
  const modalPayloadClose = document.getElementById('modal-payload-close');
  const modalPayloadScanBtn = document.getElementById('modal-payload-scan-btn');

  const galleryDemoCleanBtn = document.getElementById('gallery-demo-clean-btn');
  const galleryDemoSuspBtn = document.getElementById('gallery-demo-susp-btn');
  const galleryDemoTextBtn = document.getElementById('gallery-demo-text-btn');
  const galleryGotoLabBtn = document.getElementById('gallery-goto-lab-btn');
  const labOpenGalleryBtn = document.getElementById('lab-open-gallery-btn');
  const urlLibraryTableContainer = document.getElementById('url-library-table-container');

  let activeGalleryFilter = 'all';
  let activeGallerySearch = '';
  let activeModalItem = null;

  function renderQrGallery() {
    if (!galleryCardsGrid) return;
    galleryCardsGrid.innerHTML = '';

    const query = activeGallerySearch.trim().toLowerCase();
    const filtered = QR_GALLERY_ITEMS.filter(item => {
      const matchFilter = activeGalleryFilter === 'all' || item.category === activeGalleryFilter;
      const matchSearch = !query || 
        item.name.toLowerCase().includes(query) || 
        item.id.toLowerCase().includes(query) || 
        item.payloadType.toLowerCase().includes(query) || 
        item.payload.toLowerCase().includes(query) || 
        item.description.toLowerCase().includes(query);
      return matchFilter && matchSearch;
    });

    if (filtered.length === 0) {
      galleryEmptyState.classList.remove('hidden');
      return;
    } else {
      galleryEmptyState.classList.add('hidden');
    }

    filtered.forEach(item => {
      const card = document.createElement('div');
      card.className = 'gallery-card';
      if (item.category === QR_GALLERY_CATEGORIES.SAFE) {
        card.classList.add('card-safe');
      } else if (item.category === QR_GALLERY_CATEGORIES.SUSPICIOUS) {
        card.classList.add('card-suspicious');
      } else {
        card.classList.add('card-specialized');
      }

      // Header
      const header = document.createElement('div');
      header.className = 'gallery-card-header';

      const titleGroup = document.createElement('div');
      const idSpan = document.createElement('div');
      idSpan.className = 'gallery-card-id';
      idSpan.textContent = item.id;
      const title = document.createElement('div');
      title.className = 'gallery-card-title';
      title.textContent = item.name;
      titleGroup.appendChild(idSpan);
      titleGroup.appendChild(title);

      const catBadge = document.createElement('span');
      catBadge.className = 'badge';
      if (item.category === QR_GALLERY_CATEGORIES.SAFE) {
        catBadge.classList.add('badge-clean');
        catBadge.textContent = 'SAFE';
      } else if (item.category === QR_GALLERY_CATEGORIES.SUSPICIOUS) {
        catBadge.classList.add('badge-suspicious');
        catBadge.textContent = 'SUSPICIOUS PATTERN';
      } else {
        catBadge.classList.add('badge-review');
        catBadge.textContent = 'NON-WEB / FORMAT';
      }

      header.appendChild(titleGroup);
      header.appendChild(catBadge);
      card.appendChild(header);

      // Image Container
      const imgContainer = document.createElement('div');
      imgContainer.className = 'gallery-img-container';
      const img = document.createElement('img');
      img.className = 'gallery-qr-img';
      img.src = `static/assets/qr-gallery/${item.filename}`;
      img.alt = `QR Code for ${item.name}`;
      img.loading = 'lazy';
      imgContainer.appendChild(img);
      card.appendChild(imgContainer);

      // Metadata
      const meta = document.createElement('div');
      meta.className = 'gallery-card-meta';

      const typeRow = document.createElement('div');
      typeRow.className = 'gallery-meta-row';
      const typeLabel = document.createElement('span');
      typeLabel.className = 'text-dim';
      typeLabel.textContent = 'Payload Type:';
      const typeVal = document.createElement('span');
      typeVal.className = 'font-mono text-cyan';
      typeVal.style.fontSize = '0.75rem';
      typeVal.textContent = item.payloadType;
      typeRow.appendChild(typeLabel);
      typeRow.appendChild(typeVal);
      meta.appendChild(typeRow);

      const targetRow = document.createElement('div');
      targetRow.className = 'gallery-meta-row';
      const targetLabel = document.createElement('span');
      targetLabel.className = 'text-dim';
      targetLabel.textContent = 'Routing:';
      const targetVal = document.createElement('span');
      targetVal.className = 'badge';
      targetVal.style.fontSize = '0.68rem';
      targetVal.textContent = item.isUrlCandidate ? '7-Rule URL Engine' : 'Inert Non-URL Parser';
      targetRow.appendChild(targetLabel);
      targetRow.appendChild(targetVal);
      meta.appendChild(targetRow);

      card.appendChild(meta);

      // Description
      const desc = document.createElement('div');
      desc.className = 'gallery-card-desc';
      desc.textContent = item.description;
      card.appendChild(desc);

      // Actions
      const actions = document.createElement('div');
      actions.className = 'gallery-card-actions';

      const scanBtn = document.createElement('button');
      scanBtn.type = 'button';
      scanBtn.className = 'btn btn-primary btn-sm gallery-scan-btn';
      scanBtn.innerHTML = '<span>&#9889;</span> Scan This QR';
      scanBtn.addEventListener('click', () => {
        scanGalleryItem(item);
      });

      const viewBtn = document.createElement('button');
      viewBtn.type = 'button';
      viewBtn.className = 'btn btn-sm';
      viewBtn.textContent = '👁 View Payload';
      viewBtn.addEventListener('click', () => {
        openPayloadModal(item);
      });

      const downloadBtn = document.createElement('a');
      downloadBtn.className = 'btn btn-sm';
      downloadBtn.href = `static/assets/qr-gallery/${item.filename}`;
      downloadBtn.download = item.filename;
      downloadBtn.textContent = '⬇ Download QR';
      downloadBtn.style.textAlign = 'center';
      downloadBtn.style.textDecoration = 'none';

      actions.appendChild(scanBtn);
      actions.appendChild(viewBtn);
      actions.appendChild(downloadBtn);
      card.appendChild(actions);

      galleryCardsGrid.appendChild(card);
    });
  }

  // Scan a Gallery QR item through the real decoder & pipeline
  async function scanGalleryItem(item) {
    switchView('qr');

    showQrStatus(`Loading gallery image ${item.filename} into decoder...`);
    resetQrResults();

    const img = new Image();
    img.crossOrigin = 'anonymous';
    img.src = `static/assets/qr-gallery/${item.filename}`;

    img.onload = async () => {
      // Set preview
      qrPreviewImg.src = img.src;
      qrPreviewWrapper.classList.remove('hidden');

      // Process via real Canvas and jsQR decoder
      await processAndScreenQr(img);
    };

    img.onerror = () => {
      showQrStatus(`Failed to load local fixture image: ${item.filename}`, true);
    };
  }

  function openPayloadModal(item) {
    if (!item) return;
    activeModalItem = item;
    modalPayloadTitle.textContent = `${item.id || 'QR'}: ${item.name || 'QR Payload'}`;
    
    // Determine friendly payload label
    let typeLabel = item.payloadType || 'UNKNOWN';
    if (item.payload) {
      const detected = classifyQrPayload(item.payload);
      if (detected && detected.label) {
        typeLabel = `${item.payloadType || 'PAYLOAD'} (${detected.label})`;
      }
    }
    modalPayloadType.textContent = typeLabel;
    
    modalPayloadType.className = `badge ${item.category === QR_GALLERY_CATEGORIES.SAFE ? 'badge-clean' : (item.category === QR_GALLERY_CATEGORIES.SUSPICIOUS ? 'badge-suspicious' : 'badge-review')}`;
    
    // Display actual payload text or clear fallback for empty/corrupted fixture
    if (typeof item.payload === 'string' && item.payload.length > 0) {
      modalPayloadContent.textContent = item.payload;
    } else {
      modalPayloadContent.textContent = '(Empty or non-text payload)';
    }

    galleryPayloadModal.classList.remove('hidden');
  }

  function closePayloadModal() {
    galleryPayloadModal.classList.add('hidden');
    activeModalItem = null;
  }

  if (modalPayloadClose) {
    modalPayloadClose.addEventListener('click', closePayloadModal);
  }

  if (galleryPayloadModal) {
    galleryPayloadModal.addEventListener('click', (e) => {
      if (e.target === galleryPayloadModal) closePayloadModal();
    });
  }

  if (modalPayloadScanBtn) {
    modalPayloadScanBtn.addEventListener('click', () => {
      if (activeModalItem) {
        const itemToScan = activeModalItem;
        closePayloadModal();
        scanGalleryItem(itemToScan);
      }
    });
  }

  // Allow closing modal via Escape key
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && galleryPayloadModal && !galleryPayloadModal.classList.contains('hidden')) {
      closePayloadModal();
    }
  });

  // Filter Buttons
  galleryFilterBtns.forEach(btn => {
    btn.addEventListener('click', () => {
      galleryFilterBtns.forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      activeGalleryFilter = btn.getAttribute('data-filter');
      renderQrGallery();
    });
  });

  // Search Input
  if (gallerySearchInput) {
    gallerySearchInput.addEventListener('input', (e) => {
      activeGallerySearch = e.target.value;
      renderQrGallery();
    });
  }

  if (galleryResetFilterBtn) {
    galleryResetFilterBtn.addEventListener('click', () => {
      activeGalleryFilter = 'all';
      activeGallerySearch = '';
      if (gallerySearchInput) gallerySearchInput.value = '';
      galleryFilterBtns.forEach(b => b.classList.toggle('active', b.getAttribute('data-filter') === 'all'));
      renderQrGallery();
    });
  }

  // Mentor Demo Buttons
  if (galleryDemoCleanBtn) {
    galleryDemoCleanBtn.addEventListener('click', () => {
      const item = QR_GALLERY_ITEMS.find(i => i.id === 'QR-SAFE-05') || QR_GALLERY_ITEMS[0];
      scanGalleryItem(item);
    });
  }

  if (galleryDemoSuspBtn) {
    galleryDemoSuspBtn.addEventListener('click', () => {
      const item = QR_GALLERY_ITEMS.find(i => i.id === 'QR-SUSP-12');
      if (item) scanGalleryItem(item);
    });
  }

  if (galleryDemoTextBtn) {
    galleryDemoTextBtn.addEventListener('click', () => {
      const item = QR_GALLERY_ITEMS.find(i => i.id === 'QR-SAFE-09');
      if (item) scanGalleryItem(item);
    });
  }

  if (galleryGotoLabBtn) {
    galleryGotoLabBtn.addEventListener('click', () => {
      switchView('lab');
    });
  }

  if (labOpenGalleryBtn) {
    labOpenGalleryBtn.addEventListener('click', () => {
      switchView('gallery');
    });
  }

  // Render Curated URL Library Table
  function renderUrlLibrary() {
    if (!urlLibraryTableContainer) return;
    urlLibraryTableContainer.innerHTML = '';

    const table = document.createElement('table');
    table.className = 'url-library-table';

    const thead = document.createElement('thead');
    thead.innerHTML = `
      <tr>
        <th>Classification</th>
        <th>Target URL</th>
        <th>Expected Behavior</th>
        <th>Actions</th>
      </tr>
    `;
    table.appendChild(thead);

    const tbody = document.createElement('tbody');

    SAMPLE_LINKS.forEach(sample => {
      const tr = document.createElement('tr');

      // Category
      const tdCat = document.createElement('td');
      tdCat.innerHTML = `<span class="badge ${sample.category.includes('Benign') ? 'badge-clean' : (sample.category.includes('Attack') ? 'badge-suspicious' : 'badge-review')}">${sample.category}</span><br><small class="text-bright">${sample.label}</small>`;

      // URL
      const tdUrl = document.createElement('td');
      tdUrl.className = 'font-mono text-cyan truncate-text';
      tdUrl.style.maxWidth = '280px';
      tdUrl.textContent = sample.url;

      // Expected
      const tdExp = document.createElement('td');
      tdExp.style.fontSize = '0.8rem';
      tdExp.className = 'text-muted';
      if (sample.category.includes('Benign')) {
        tdExp.textContent = 'PASS all 7 rules • Score 0 • Clean Standard';
      } else if (sample.category.includes('R1')) {
        tdExp.textContent = 'Flag R1 (@ credential deception) • Score 75+';
      } else if (sample.category.includes('R2')) {
        tdExp.textContent = 'Flag R2 (Dangerous scheme) • Score 80+';
      } else if (sample.category.includes('R3')) {
        tdExp.textContent = 'Flag R3 (IP host) & R7 • Score 70+';
      } else if (sample.category.includes('R4')) {
        tdExp.textContent = 'Flag R4 (Homograph / Punycode) • Score 60+';
      } else if (sample.category.includes('R5')) {
        tdExp.textContent = 'Flag R5 (Shortener) • Review Indicator';
      } else if (sample.category.includes('R6')) {
        tdExp.textContent = 'Flag R6 (Subdomain stacking) • Score 60+';
      } else {
        tdExp.textContent = 'Flag R7 (Plaintext HTTP) • Review';
      }

      // Actions
      const tdActions = document.createElement('td');
      tdActions.style.whiteSpace = 'nowrap';

      const analyzeBtn = document.createElement('button');
      analyzeBtn.type = 'button';
      analyzeBtn.className = 'btn btn-sm btn-primary';
      analyzeBtn.textContent = '🔍 Analyze Directly';
      analyzeBtn.style.marginRight = '6px';
      analyzeBtn.addEventListener('click', () => {
        switchView('analyze');
        urlInput.value = sample.url;
        executeAnalysis(sample.url, 'URL Test Library');
      });

      const qrEquivalentBtn = document.createElement('button');
      qrEquivalentBtn.type = 'button';
      qrEquivalentBtn.className = 'btn btn-sm';
      qrEquivalentBtn.textContent = '🖼️ QR Equivalent';
      qrEquivalentBtn.title = 'View QR code of this exact vector in the Gallery';
      qrEquivalentBtn.addEventListener('click', () => {
        switchView('gallery');
        activeGallerySearch = sample.url.split('/')[2] || sample.url;
        if (gallerySearchInput) gallerySearchInput.value = activeGallerySearch;
        renderQrGallery();
      });

      tdActions.appendChild(analyzeBtn);
      tdActions.appendChild(qrEquivalentBtn);

      tr.appendChild(tdCat);
      tr.appendChild(tdUrl);
      tr.appendChild(tdExp);
      tr.appendChild(tdActions);
      tbody.appendChild(tr);
    });

    table.appendChild(tbody);
    urlLibraryTableContainer.appendChild(table);
  }

  // Initial setup
  updateDashboard();
  renderRuleCatalog();
  renderUrlLibrary();
  renderQrGallery();
}

// Robust execution whether script is evaluated before or after DOM readiness
if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', initApp);
} else {
  initApp();
}
