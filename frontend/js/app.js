/* ScamShield Frontend Application Logic
 * Communicates strictly with the Flask backend API (no API keys in browser code).
 */

(function () {
  "use strict";

  const MAX_UPLOAD_MB = 5;
  const ALLOWED_EXTS = [".png", ".jpg", ".jpeg"];
  const ALLOWED_MIMES = ["image/png", "image/jpeg"];

  const SAMPLE_EMAILS = {
    phishing: {
      sender: "security-alerts@verify-bank-notice.xyz",
      subject: "URGENT: Your bank account will be suspended in 24 hours",
      body:
        "Dear Customer,\n\nWe detected unusual login activity on your account. Your account will be permanently suspended within 24 hours unless you verify your identity immediately.\n\nPlease click the link below and enter your login password and one-time password (OTP) to avoid closure:\nhttp://secure-bank-verify-login.xyz/kyc-update\n\nFailure to complete this verification will require a processing fee of ₹2,500.\n\nThank you,\nSecurity Support Team",
    },
    legitimate: {
      sender: "events@university-cs.edu",
      subject: "Reminder: Friday Lab Session on SQL Databases",
      body:
        "Hello students,\n\nThis is a quick reminder that our Friday database lab starts at 10:00 AM in Room 204. Please bring your laptop and review Chapter 3 on relational tables and foreign keys before class.\n\nNo personal details or payments are needed. Feel free to reply to this email or speak to me during office hours if you have any questions.\n\nBest regards,\nProf. Ananya Sharma\nDepartment of Computer Science",
    },
  };

  /* ---------- Utilities ---------- */

  function escapeHtml(value) {
    return String(value ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#039;");
  }

  function formatDate(isoString) {
    if (!isoString) return "—";
    const parsed = new Date(isoString);
    if (Number.isNaN(parsed.getTime())) return String(isoString);
    return parsed.toLocaleString(undefined, {
      year: "numeric",
      month: "short",
      day: "numeric",
      hour: "2-digit",
      minute: "2-digit",
    });
  }

  function getRiskMeta(level) {
    const upper = String(level || "").toUpperCase();
    if (upper === "DANGEROUS") {
      return {
        label: "DANGEROUS EMAIL",
        short: "Dangerous",
        badgeClass: "badge-dangerous",
        bannerClass: "risk-banner-dangerous",
        barClass: "score-bar-dangerous",
      };
    }
    if (upper === "SUSPICIOUS") {
      return {
        label: "SUSPICIOUS EMAIL",
        short: "Suspicious",
        badgeClass: "badge-suspicious",
        bannerClass: "risk-banner-suspicious",
        barClass: "score-bar-suspicious",
      };
    }
    return {
      label: "SAFE EMAIL",
      short: "Safe",
      badgeClass: "badge-safe",
      bannerClass: "risk-banner-safe",
      barClass: "score-bar-safe",
    };
  }

  function showAlert(containerId, message, variant = "danger") {
    const el = document.getElementById(containerId);
    if (!el) return;
    el.className = `alert alert-${variant}`;
    el.textContent = message;
    el.classList.remove("hidden");
  }

  function hideAlert(containerId) {
    const el = document.getElementById(containerId);
    if (!el) return;
    el.classList.add("hidden");
    el.textContent = "";
  }

  async function apiRequest(url, options = {}) {
    const response = await fetch(url, options);
    let data = {};
    try {
      data = await response.json();
    } catch (_err) {
      data = {};
    }
    if (!response.ok) {
      const msg =
        data.message ||
        `Request failed with status ${response.status}. Please try again.`;
      const error = new Error(msg);
      error.status = response.status;
      error.code = data.error || "api_error";
      throw error;
    }
    return data;
  }

  function initNavigation() {
    const toggle = document.getElementById("nav-toggle");
    const links = document.getElementById("nav-links");
    if (toggle && links) {
      toggle.addEventListener("click", () => {
        const isOpen = links.classList.toggle("open");
        toggle.setAttribute("aria-expanded", String(isOpen));
      });
    }
  }

  async function checkServiceNotice() {
    const banner = document.getElementById("ai-status-banner");
    if (!banner) return;
    try {
      const health = await apiRequest("/api/health");
      const info = health.integrations || {};
      if (!info.gemini_configured && info.mock_ai_active) {
        banner.className = "alert alert-warning";
        banner.textContent =
          "Demo note: GEMINI_API_KEY is not set. ScamShield is currently running with the clearly labelled MOCK_PROVIDER for offline testing.";
        banner.classList.remove("hidden");
      } else if (!info.gemini_configured) {
        banner.className = "alert alert-info";
        banner.textContent =
          "Setup note: GEMINI_API_KEY is not configured yet. Add your key in the backend .env file to enable live Google Gemini analysis.";
        banner.classList.remove("hidden");
      }
    } catch (_err) {
      // Ignore quietly if health banner cannot be loaded.
    }
  }

  /* ---------- Dashboard Page ---------- */

  async function initDashboardPage() {
    const tbody = document.getElementById("history-table-body");
    if (!tbody) return;

    const totalEl = document.getElementById("stat-total");
    const safeEl = document.getElementById("stat-safe");
    const suspiciousEl = document.getElementById("stat-suspicious");
    const dangerousEl = document.getElementById("stat-dangerous");
    const loadingEl = document.getElementById("dashboard-loading");
    const emptyEl = document.getElementById("dashboard-empty");
    const tableWrap = document.getElementById("history-table-wrap");
    const refreshBtn = document.getElementById("refresh-dashboard-btn");

    async function loadDashboard() {
      hideAlert("dashboard-alert");
      if (loadingEl) loadingEl.classList.remove("hidden");
      if (tableWrap) tableWrap.classList.add("hidden");
      if (emptyEl) emptyEl.classList.add("hidden");

      try {
        const data = await apiRequest("/api/history?limit=25");
        const stats = data.stats || {};
        if (totalEl) totalEl.textContent = String(stats.total ?? 0);
        if (safeEl) safeEl.textContent = String(stats.safe ?? 0);
        if (suspiciousEl) suspiciousEl.textContent = String(stats.suspicious ?? 0);
        if (dangerousEl) dangerousEl.textContent = String(stats.dangerous ?? 0);

        const scans = Array.isArray(data.scans) ? data.scans : [];
        if (scans.length === 0) {
          if (emptyEl) emptyEl.classList.remove("hidden");
          tbody.innerHTML = "";
        } else {
          tbody.innerHTML = scans
            .map((scan) => {
              const meta = getRiskMeta(scan.risk_level);
              const subject = scan.email_subject || "(No subject)";
              const sender = scan.sender_email || "(Not provided)";
              const typeBadge =
                scan.input_type === "image"
                  ? '<span class="badge badge-primary">Screenshot</span>'
                  : '<span class="badge badge-neutral">Text</span>';
              return `
                <tr>
                  <td class="cell-ellipsis" title="${escapeHtml(subject)}"><strong>${escapeHtml(subject)}</strong></td>
                  <td class="cell-ellipsis" title="${escapeHtml(sender)}">${escapeHtml(sender)}</td>
                  <td>${typeBadge}</td>
                  <td><span class="badge ${meta.badgeClass}">${escapeHtml(meta.short)}</span></td>
                  <td><strong>${escapeHtml(scan.risk_score)}</strong>/100</td>
                  <td>${escapeHtml(formatDate(scan.created_at))}</td>
                  <td><a class="btn btn-secondary btn-sm" href="results.html?scan_id=${encodeURIComponent(scan.id)}">View</a></td>
                </tr>
              `;
            })
            .join("");
          if (tableWrap) tableWrap.classList.remove("hidden");
        }
      } catch (err) {
        showAlert("dashboard-alert", err.message, "danger");
      } finally {
        if (loadingEl) loadingEl.classList.add("hidden");
      }
    }

    if (refreshBtn) {
      refreshBtn.addEventListener("click", loadDashboard);
    }

    await checkServiceNotice();
    await loadDashboard();
  }

  /* ---------- Email Text Scanner Page ---------- */

  function initEmailScannerPage() {
    const form = document.getElementById("email-scan-form");
    if (!form) return;

    const senderInput = document.getElementById("sender-email");
    const subjectInput = document.getElementById("email-subject");
    const bodyInput = document.getElementById("email-body");
    const scanBtn = document.getElementById("scan-email-btn");
    const clearBtn = document.getElementById("clear-email-btn");
    const charCount = document.getElementById("body-char-count");
    const samplePhishingBtn = document.getElementById("sample-phishing-btn");
    const sampleLegitBtn = document.getElementById("sample-legit-btn");

    function updateCharCount() {
      if (charCount && bodyInput) {
        charCount.textContent = `${bodyInput.value.length.toLocaleString()} / 50,000 chars`;
      }
    }

    if (bodyInput) {
      bodyInput.addEventListener("input", updateCharCount);
      updateCharCount();
    }

    if (samplePhishingBtn) {
      samplePhishingBtn.addEventListener("click", () => {
        senderInput.value = SAMPLE_EMAILS.phishing.sender;
        subjectInput.value = SAMPLE_EMAILS.phishing.subject;
        bodyInput.value = SAMPLE_EMAILS.phishing.body;
        updateCharCount();
        hideAlert("scanner-alert");
      });
    }

    if (sampleLegitBtn) {
      sampleLegitBtn.addEventListener("click", () => {
        senderInput.value = SAMPLE_EMAILS.legitimate.sender;
        subjectInput.value = SAMPLE_EMAILS.legitimate.subject;
        bodyInput.value = SAMPLE_EMAILS.legitimate.body;
        updateCharCount();
        hideAlert("scanner-alert");
      });
    }

    if (clearBtn) {
      clearBtn.addEventListener("click", () => {
        form.reset();
        updateCharCount();
        hideAlert("scanner-alert");
        if (bodyInput) bodyInput.focus();
      });
    }

    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      hideAlert("scanner-alert");

      const sender = senderInput.value.trim();
      const subject = subjectInput.value.trim();
      const body = bodyInput.value.trim();

      if (!body) {
        showAlert("scanner-alert", "Please paste the email body content before scanning.", "warning");
        bodyInput.focus();
        return;
      }

      const originalHtml = scanBtn.innerHTML;
      scanBtn.disabled = true;
      scanBtn.innerHTML = '<span class="spinner" aria-hidden="true"></span> Scanning Email...';

      try {
        const result = await apiRequest("/api/analyze/email", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            sender_email: sender,
            email_subject: subject,
            email_body: body,
          }),
        });
        try {
          sessionStorage.setItem("scamshield_last_result", JSON.stringify(result));
        } catch (_err) {
          // Storage quota errors should not block redirect.
        }
        window.location.href = `results.html?scan_id=${encodeURIComponent(result.scan_id)}`;
      } catch (err) {
        showAlert("scanner-alert", err.message, "danger");
      } finally {
        scanBtn.disabled = false;
        scanBtn.innerHTML = originalHtml;
      }
    });

    checkServiceNotice();
  }

  /* ---------- Image Screenshot Scanner Page ---------- */

  function initImageScannerPage() {
    const dropzone = document.getElementById("image-dropzone");
    const fileInput = document.getElementById("image-file-input");
    if (!dropzone || !fileInput) return;

    const selectBtn = document.getElementById("select-image-btn");
    const previewContainer = document.getElementById("image-preview-container");
    const previewImg = document.getElementById("image-preview");
    const fileInfoEl = document.getElementById("image-file-info");
    const removeBtn = document.getElementById("remove-image-btn");
    const scanBtn = document.getElementById("scan-image-btn");

    let selectedFile = null;
    let previewUrl = null;

    function clearSelection() {
      selectedFile = null;
      fileInput.value = "";
      if (previewUrl) {
        URL.revokeObjectURL(previewUrl);
        previewUrl = null;
      }
      previewImg.removeAttribute("src");
      previewContainer.classList.add("hidden");
      dropzone.classList.remove("hidden");
      scanBtn.disabled = true;
    }

    function handleFile(file) {
      hideAlert("image-alert");
      if (!file) return;

      const lowerName = file.name.toLowerCase();
      const hasValidExt = ALLOWED_EXTS.some((ext) => lowerName.endsWith(ext));
      const hasValidMime = !file.type || ALLOWED_MIMES.includes(file.type);

      if (!hasValidExt || !hasValidMime) {
        showAlert(
          "image-alert",
          "Unsupported file format. Please select a PNG, JPG, or JPEG screenshot.",
          "warning"
        );
        clearSelection();
        return;
      }

      const maxBytes = MAX_UPLOAD_MB * 1024 * 1024;
      if (file.size > maxBytes) {
        showAlert(
          "image-alert",
          `Image is too large (${(file.size / (1024 * 1024)).toFixed(2)} MB). Maximum allowed size is ${MAX_UPLOAD_MB} MB.`,
          "warning"
        );
        clearSelection();
        return;
      }

      selectedFile = file;
      if (previewUrl) URL.revokeObjectURL(previewUrl);
      previewUrl = URL.createObjectURL(file);
      previewImg.src = previewUrl;
      fileInfoEl.textContent = `${file.name} (${(file.size / 1024).toFixed(1)} KB)`;
      previewContainer.classList.remove("hidden");
      dropzone.classList.add("hidden");
      scanBtn.disabled = false;
    }

    dropzone.addEventListener("click", (e) => {
      if (e.target !== selectBtn) fileInput.click();
    });
    if (selectBtn) {
      selectBtn.addEventListener("click", (e) => {
        e.stopPropagation();
        fileInput.click();
      });
    }

    fileInput.addEventListener("change", () => {
      if (fileInput.files && fileInput.files[0]) {
        handleFile(fileInput.files[0]);
      }
    });

    ["dragenter", "dragover"].forEach((eventName) => {
      dropzone.addEventListener(eventName, (e) => {
        e.preventDefault();
        e.stopPropagation();
        dropzone.classList.add("dragover");
      });
    });

    ["dragleave", "drop"].forEach((eventName) => {
      dropzone.addEventListener(eventName, (e) => {
        e.preventDefault();
        e.stopPropagation();
        dropzone.classList.remove("dragover");
      });
    });

    dropzone.addEventListener("drop", (e) => {
      const files = e.dataTransfer && e.dataTransfer.files;
      if (files && files[0]) {
        handleFile(files[0]);
      }
    });

    removeBtn.addEventListener("click", () => {
      hideAlert("image-alert");
      clearSelection();
    });

    scanBtn.addEventListener("click", async () => {
      hideAlert("image-alert");
      if (!selectedFile) {
        showAlert("image-alert", "Please upload an email screenshot first.", "warning");
        return;
      }

      const originalHtml = scanBtn.innerHTML;
      scanBtn.disabled = true;
      removeBtn.disabled = true;
      scanBtn.innerHTML = '<span class="spinner" aria-hidden="true"></span> Analysing Screenshot...';

      const formData = new FormData();
      formData.append("image", selectedFile);

      try {
        const result = await apiRequest("/api/analyze/email-image", {
          method: "POST",
          body: formData,
        });
        try {
          sessionStorage.setItem("scamshield_last_result", JSON.stringify(result));
        } catch (_err) {
          // Ignore storage quota issues.
        }
        window.location.href = `results.html?scan_id=${encodeURIComponent(result.scan_id)}`;
      } catch (err) {
        showAlert("image-alert", err.message, "danger");
      } finally {
        scanBtn.disabled = !selectedFile;
        removeBtn.disabled = false;
        scanBtn.innerHTML = originalHtml;
      }
    });

    checkServiceNotice();
  }

  /* ---------- Results Page ---------- */

  async function initResultsPage() {
    const contentEl = document.getElementById("results-content");
    if (!contentEl) return;

    const loadingEl = document.getElementById("results-loading");
    const emptyEl = document.getElementById("results-empty");

    const params = new URLSearchParams(window.location.search);
    const scanIdParam = params.get("scan_id");

    let data = null;

    if (scanIdParam) {
      try {
        data = await apiRequest(`/api/history/${encodeURIComponent(scanIdParam)}`);
      } catch (err) {
        loadingEl.classList.add("hidden");
        showAlert("results-alert", err.message, "danger");
        emptyEl.classList.remove("hidden");
        return;
      }
    } else {
      try {
        const cached = sessionStorage.getItem("scamshield_last_result");
        if (cached) data = JSON.parse(cached);
      } catch (_err) {
        data = null;
      }
    }

    loadingEl.classList.add("hidden");

    if (!data) {
      emptyEl.classList.remove("hidden");
      return;
    }

    renderResults(data);
    contentEl.classList.remove("hidden");
  }

  function renderResults(data) {
    const meta = getRiskMeta(data.risk_level);
    const banner = document.getElementById("risk-banner");
    banner.className = `risk-banner ${meta.bannerClass}`;

    document.getElementById("risk-level-badge").className = `badge ${meta.badgeClass}`;
    document.getElementById("risk-level-badge").textContent = data.risk_level || "SAFE";
    document.getElementById("risk-heading").textContent = meta.label;
    document.getElementById("risk-summary").textContent =
      data.summary || "Analysis completed.";
    document.getElementById("risk-score-value").textContent = String(data.risk_score ?? 0);

    const bar = document.getElementById("risk-score-bar");
    bar.className = `score-bar-fill ${meta.barClass}`;
    bar.style.width = `${Math.max(0, Math.min(100, Number(data.risk_score ?? 0)))}%`;

    const mockNotice = document.getElementById("mock-provider-notice");
    if (data.is_mock) {
      mockNotice.textContent =
        "MOCK PROVIDER OUTPUT: This analysis was generated by ScamShield's offline keyword test provider because GEMINI_API_KEY was not active. Do not treat it as real Google Gemini AI analysis.";
      mockNotice.classList.remove("hidden");
    }

    const screenshotNotice = document.getElementById("screenshot-disclaimer-notice");
    if (data.input_type === "image") {
      screenshotNotice.textContent =
        data.screenshot_disclaimer ||
        "Important limitation: A screenshot cannot independently verify email headers or prove that a sender is authentic. Suspicious indicators are not verified evidence.";
      screenshotNotice.classList.remove("hidden");
    }

    document.getElementById("heuristic-disclaimer").textContent =
      data.heuristic_disclaimer ||
      "Risk scores are heuristic classifications to guide safety decisions, not verified probabilities of fraud.";

    // Metadata
    document.getElementById("meta-sender").textContent =
      data.sender_email || "(Not provided)";
    document.getElementById("meta-subject").textContent =
      data.email_subject || "(Not provided)";
    document.getElementById("meta-input-type").textContent =
      data.input_type === "image" ? "Email Screenshot (Image)" : "Email Text";
    document.getElementById("meta-source").textContent =
      data.analysis_source || "UNKNOWN";
    document.getElementById("meta-date").textContent = formatDate(data.created_at);

    // Explanation & recommendation
    document.getElementById("risk-explanation").textContent =
      data.explanation || "No additional explanation was provided.";
    document.getElementById("risk-recommendation").textContent =
      data.recommendation || "Exercise caution before clicking links or sharing sensitive details.";

    // Red flags
    const flagsList = document.getElementById("red-flags-list");
    const flags = Array.isArray(data.red_flags) ? data.red_flags : [];
    if (flags.length === 0) {
      flagsList.innerHTML =
        '<div class="alert alert-success" style="margin-bottom:0;">No specific red flags were listed for this email. Remember to stay cautious with unexpected requests.</div>';
    } else {
      flagsList.innerHTML = flags
        .map((flag) => {
          const sev = String(flag.severity || "MEDIUM").toUpperCase();
          const sevClass =
            sev === "HIGH"
              ? "flag-item-high"
              : sev === "LOW"
              ? "flag-item-low"
              : "flag-item-medium";
          const badgeCls =
            sev === "HIGH"
              ? "badge-dangerous"
              : sev === "LOW"
              ? "badge-primary"
              : "badge-suspicious";
          return `
            <div class="flag-item ${sevClass}">
              <div class="flag-item-header">
                <span class="flag-item-title">${escapeHtml(flag.title || "Indicator")}</span>
                <span class="badge ${badgeCls}">${escapeHtml(sev)}</span>
              </div>
              <p class="flag-item-desc">${escapeHtml(flag.description || "")}</p>
            </div>
          `;
        })
        .join("");
    }

    // URL Analysis
    const urlCard = document.getElementById("url-analysis-card");
    const urlList = document.getElementById("url-analysis-list");
    const urlNote = document.getElementById("url-sb-note");
    const urlAnalysis = data.url_analysis || {};
    const urls = Array.isArray(urlAnalysis.urls) ? urlAnalysis.urls : [];

    if (urls.length === 0) {
      urlNote.textContent = "No URLs were detected in this email.";
      urlList.innerHTML = "";
    } else {
      urlNote.textContent =
        urlAnalysis.safe_browsing_message ||
        "ScamShield inspects URL text safely and never visits suspicious links.";
      urlList.innerHTML = urls
        .map((item) => {
          const risk = String(item.heuristic_risk || "LOW").toUpperCase();
          const riskBadge =
            risk === "HIGH"
              ? "badge-dangerous"
              : risk === "MEDIUM"
              ? "badge-suspicious"
              : "badge-safe";
          const sb = String(item.safe_browsing_status || "NOT_CONFIGURED");
          const sbBadge =
            sb === "FLAGGED"
              ? "badge-dangerous"
              : sb === "CHECKED_CLEAN"
              ? "badge-safe"
              : "badge-neutral";
          const sbLabel =
            sb === "FLAGGED"
              ? "Safe Browsing: Flagged"
              : sb === "CHECKED_CLEAN"
              ? "Safe Browsing: Clean"
              : sb === "UNAVAILABLE"
              ? "Safe Browsing: Unavailable"
              : "Safe Browsing: Not Configured";
          const staticFlags = Array.isArray(item.static_flags) ? item.static_flags : [];
          const flagsHtml = staticFlags.length
            ? `<ul class="url-flags">${staticFlags.map((f) => `<li>${escapeHtml(f)}</li>`).join("")}</ul>`
            : '<div style="font-size:0.84rem;color:var(--subtle);">No static lexical warnings detected.</div>';

          return `
            <div class="url-item">
              <div class="url-string">${escapeHtml(item.url)}</div>
              <div class="url-meta">
                <span class="badge ${riskBadge}">Static Risk: ${escapeHtml(risk)}</span>
                <span class="badge ${sbBadge}">${escapeHtml(sbLabel)}</span>
                <span class="badge badge-neutral">Domain: ${escapeHtml(item.domain || "unknown")}</span>
              </div>
              ${flagsHtml}
            </div>
          `;
        })
        .join("");
    }
    urlCard.classList.remove("hidden");

    // Extracted text panel for screenshot scans
    const extractedCard = document.getElementById("extracted-email-card");
    if (data.input_type === "image" && data.extracted_email) {
      const textEl = document.getElementById("extracted-email-body");
      textEl.textContent =
        data.extracted_email.email_body ||
        "(No readable email body text was extracted from this screenshot.)";
      extractedCard.classList.remove("hidden");
    }

    // Report button link
    const reportBtn = document.getElementById("report-this-email-btn");
    if (data.scan_id) {
      reportBtn.href = `reports.html?scan_id=${encodeURIComponent(data.scan_id)}`;
    } else {
      reportBtn.href = "reports.html";
    }
  }

  /* ---------- Reports Page ---------- */

  async function initReportsPage() {
    const form = document.getElementById("scam-report-form");
    if (!form) return;

    const scanIdInput = document.getElementById("report-scan-id");
    const senderInput = document.getElementById("report-sender");
    const subjectInput = document.getElementById("report-subject");
    const reasonInput = document.getElementById("report-reason");
    const riskContextBox = document.getElementById("report-scan-context");
    const submitBtn = document.getElementById("save-report-btn");
    const reportsBody = document.getElementById("reports-table-body");
    const reportsEmpty = document.getElementById("reports-empty");
    const reportsTableWrap = document.getElementById("reports-table-wrap");
    const externalNotice = document.getElementById("external-portal-notice");

    // Pre-fill from ?scan_id=...
    const params = new URLSearchParams(window.location.search);
    const prefillScanId = params.get("scan_id");
    if (prefillScanId) {
      try {
        const scan = await apiRequest(`/api/history/${encodeURIComponent(prefillScanId)}`);
        scanIdInput.value = String(scan.scan_id);
        senderInput.value = scan.sender_email || "";
        subjectInput.value = scan.email_subject || "";
        reasonInput.value =
          scan.summary || `Flagged as ${scan.risk_level} (${scan.risk_score}/100) by ScamShield.`;
        const meta = getRiskMeta(scan.risk_level);
        riskContextBox.innerHTML = `
          Linked to Scan #${escapeHtml(scan.scan_id)}:
          <span class="badge ${meta.badgeClass}" style="margin:0 0.35rem;">${escapeHtml(scan.risk_level)}</span>
          Score ${escapeHtml(scan.risk_score)}/100
        `;
        riskContextBox.classList.remove("hidden");
      } catch (_err) {
        // Proceed with blank form if scan ID not found.
      }
    }

    async function loadReports() {
      try {
        const data = await apiRequest("/api/reports?limit=100");
        const reports = Array.isArray(data.reports) ? data.reports : [];
        if (reports.length === 0) {
          reportsEmpty.classList.remove("hidden");
          reportsTableWrap.classList.add("hidden");
          reportsBody.innerHTML = "";
        } else {
          reportsEmpty.classList.add("hidden");
          reportsTableWrap.classList.remove("hidden");
          reportsBody.innerHTML = reports
            .map((r) => {
              const riskBadge = r.risk_level
                ? `<span class="badge ${getRiskMeta(r.risk_level).badgeClass}">${escapeHtml(r.risk_level)}</span>`
                : '<span class="badge badge-neutral">Manual</span>';
              return `
                <tr>
                  <td class="cell-ellipsis" title="${escapeHtml(r.email_subject)}"><strong>${escapeHtml(r.email_subject)}</strong></td>
                  <td class="cell-ellipsis" title="${escapeHtml(r.sender_email || "")}">${escapeHtml(r.sender_email || "(Not provided)")}</td>
                  <td>${riskBadge}</td>
                  <td style="max-width:260px;">${escapeHtml(r.report_reason)}</td>
                  <td><span class="badge badge-primary">Saved in ScamShield</span></td>
                  <td>${escapeHtml(formatDate(r.created_at))}</td>
                </tr>
              `;
            })
            .join("");
        }
      } catch (err) {
        showAlert("reports-alert", err.message, "danger");
      }
    }

    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      hideAlert("reports-alert");

      const subject = subjectInput.value.trim();
      const reason = reasonInput.value.trim();
      const sender = senderInput.value.trim();
      const scanIdRaw = scanIdInput.value.trim();

      if (!subject || !reason) {
        showAlert(
          "reports-alert",
          "Please enter both the email subject and the reason for reporting.",
          "warning"
        );
        return;
      }

      const originalHtml = submitBtn.innerHTML;
      submitBtn.disabled = true;
      submitBtn.innerHTML = '<span class="spinner" aria-hidden="true"></span> Saving Report...';

      const payload = {
        email_subject: subject,
        sender_email: sender,
        report_reason: reason,
      };
      if (scanIdRaw) {
        payload.scan_id = Number(scanIdRaw);
      }

      try {
        const res = await apiRequest("/api/reports", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
        });
        showAlert(
          "reports-alert",
          res.message ||
            "Report saved inside ScamShield only. No external complaint has been submitted.",
          "success"
        );
        form.reset();
        scanIdInput.value = "";
        riskContextBox.classList.add("hidden");
        await loadReports();
      } catch (err) {
        showAlert("reports-alert", err.message, "danger");
      } finally {
        submitBtn.disabled = false;
        submitBtn.innerHTML = originalHtml;
      }
    });

    // Clearly indicate when an external official portal link is opened.
    document.querySelectorAll("[data-official-portal]").forEach((link) => {
      link.addEventListener("click", () => {
        const name = link.getAttribute("data-official-portal") || "Official reporting portal";
        externalNotice.className = "alert alert-info";
        externalNotice.textContent = `Official website opened: ${name}. Note that ScamShield does not submit complaints on your behalf and cannot confirm whether an external complaint was filed.`;
        externalNotice.classList.remove("hidden");
      });
    });

    await loadReports();
  }

  /* ---------- Bootstrap ---------- */

  document.addEventListener("DOMContentLoaded", () => {
    initNavigation();
    initDashboardPage();
    initEmailScannerPage();
    initImageScannerPage();
    initResultsPage();
    initReportsPage();
  });
})();
