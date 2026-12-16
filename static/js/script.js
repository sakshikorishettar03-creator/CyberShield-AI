/* ==========================================================================
   CyberShield AI — Frontend Application Logic
   ========================================================================== */

(() => {
  "use strict";

  const SAMPLE_MESSAGES = {
    phishing_high:
      "URGENT: Dear SBI Customer, your YONO NetBanking account will be suspended today due to incomplete KYC. Click immediately to verify your PAN and share OTP at http://sbi-kyc-verify.top/login?redirect=http%3A%2F%2Fevil.xyz",
    arrest_high:
      "CBI INVESTIGATION NOTICE: Your Aadhaar is linked to a seized FedEx parcel containing illegal drugs and money laundering. You are under digital arrest. Do not disconnect—join Skype video call interrogation immediately, share your screen, and transfer Rs. 45,000 for RBI verification to avoid arrest.",
    delivery_med:
      "India Post Notice: Your parcel delivery failed. Reschedule via https://bit.ly/3xParcel",
    safe_low:
      "Hi Priya, just checking if we are still meeting at the college library at 4:30 PM for our hackathon presentation prep. Let me know!",
  };

  const THREAT_DETAILS = {
    phishing: {
      eyebrow: "Phishing Attacks",
      title: "How Phishing Steals Credentials & Money",
      description:
        "Phishing uses fake SMS (smishing), WhatsApp messages, emails, and lookalike login websites pretending to be trusted banks, courier companies, or payment apps.",
      tactics: [
        "Urgent Fear Triggers: Threatening 'Account blocked today' or 'KYC expiring in 2 hours' to rush victims.",
        "Deceptive Lookalike URLs: Replacing letters (e.g., sbi-0nline, paypa1, .top/.xyz TLDs) or hiding domains behind URL shorteners.",
        "Credential Harvesting Forms: Fake netbanking portals asking for Customer ID, password, ATM PIN, CVV, and live OTP.",
      ],
      example:
        "\"Dear HDFC Customer, your account is suspended. Update KYC within 24 hours at http://hdfc-kyc-alert.xyz/verify and enter OTP.\"",
      sampleKey: "phishing_high",
      safetySteps: [
        "Never click login or KYC links inside SMS or email messages.",
        "Open your bank's official app or type the verified URL manually.",
        "Remember: HTTPS padlock only encrypts traffic—scammers also use HTTPS.",
      ],
    },
    digital_arrest: {
      eyebrow: "Digital Arrest Scams",
      title: "Fake Police, CBI, ED & TRAI Video Interrogation Scams",
      description:
        "Scammers impersonate law enforcement or telecom regulators, falsely claiming your Aadhaar, SIM, or a courier parcel is tied to money laundering or narcotics—and claim you are under 'Digital Arrest'.",
      tactics: [
        "Psychological Isolation: Commanding victims to stay on Skype/WhatsApp video calls and keep the matter 'strictly confidential'.",
        "Fake Authority Props: Fraudsters wear police uniforms in fabricated police-station rooms and show forged arrest warrants.",
        "Extortion via 'Verification': Pressuring victims to transfer savings to an 'RBI/Court verification account' to clear their name.",
      ],
      example:
        "\"Mumbai Crime Branch: Your Aadhaar is linked to a seized parcel. You are under digital arrest. Stay on video call and transfer funds for verification to avoid arrest.\"",
      sampleKey: "arrest_high",
      safetySteps: [
        "Know the Law: There is NO 'digital arrest' under Indian law—police never interrogate or arrest via video call.",
        "Hang up immediately and block the caller; never share your screen or transfer money.",
        "Dial 1930 (24/7 India Cyber Crime Helpline) or report at https://cybercrime.gov.in.",
      ],
    },
    malicious_apps: {
      eyebrow: "Malicious Applications",
      title: "Fake Android APKs, Spyware & Excessive Permissions",
      description:
        "Attackers distribute trojanized Android .apk files over WhatsApp or fake websites disguised as bank KYC tools, traffic challans, wedding invitations, or reward apps.",
      tactics: [
        "Sideloading Bypass: Guiding victims to enable 'Install unknown apps' to bypass Google Play Protect.",
        "Permission Abuse: Requesting READ_SMS, RECEIVE_SMS, SYSTEM_ALERT_WINDOW, and BIND_ACCESSIBILITY_SERVICE to steal OTPs silently.",
        "Dropper Behavior: Using REQUEST_INSTALL_PACKAGES to install hidden spyware or remote-access tools.",
      ],
      example:
        "A 2 MB 'BankKYC_Update.apk' sent on WhatsApp requesting Accessibility, Overlay, SMS, and Contact permissions.",
      sampleKey: null,
      safetySteps: [
        "Download apps strictly from Google Play Store or Apple App Store.",
        "Audit permissions: a wallpaper, PDF, or KYC viewer never needs SMS or Accessibility access.",
        "Test suspicious .apk files statically in CyberShield APK Guard before ever trusting them.",
      ],
    },
  };

  const EMERGENCY_PLAYBOOKS = {
    clicked_link: {
      title: "What to Do If You Clicked a Suspicious Link",
      summary: "Clicking a link alone doesn't always compromise your device unless you entered details or downloaded a file—act quickly to stay safe.",
      steps: [
        "Close the browser tab immediately without entering any passwords, OTPs, card numbers, or personal data.",
        "Do NOT allow browser notifications or download any APK/EXE file prompted by the page.",
        "Check your Downloads folder and delete any unexpected files without opening them.",
        "Clear browser cache/cookies for unknown sites and run a device security scan (Google Play Protect / trusted AV).",
        "If you entered any login password on that page, change that password immediately and enable 2FA.",
      ],
    },
    shared_otp: {
      title: "What to Do Immediately After Sharing an OTP or PIN",
      summary: "Financial fraud recovery depends on the 'Golden Hour'—speed is critical to freeze stolen funds.",
      steps: [
        "Call India's National Cyber Crime Helpline 1930 immediately (24/7 toll-free) to report unauthorized transactions.",
        "Contact your bank's official 24/7 fraud helpline (from the back of your debit/credit card) to block your card, UPI, and NetBanking.",
        "Temporarily disable international & online card transactions via your official banking app.",
        "File a detailed complaint on https://cybercrime.gov.in with transaction IDs, timestamps, and screenshots.",
        "Change your NetBanking password, UPI PIN, and email password from a clean device.",
      ],
    },
    installed_apk: {
      title: "What to Do After Installing a Suspicious Application (.apk)",
      summary: "Malicious APKs can forward SMS OTPs and mirror your screen while connected to the internet.",
      steps: [
        "Disconnect Wi-Fi and Mobile Data immediately (turn on Airplane Mode) to cut off remote attacker access.",
        "Go to Settings > Apps > Special App Access > Device Admin Apps and revoke admin rights from any suspicious app.",
        "Check Accessibility Services and disable any unfamiliar app listed there.",
        "Uninstall the suspicious app immediately. If it refuses to uninstall, boot Android into Safe Mode and uninstall it.",
        "Once removed, reconnect and change all banking/email passwords, monitor bank statements, and dial 1930 if money was debited.",
      ],
    },
    digital_arrest: {
      title: "What to Do If Threatened with 'Digital Arrest'",
      summary: "Stay calm—police, CBI, ED, NCB, and RBI never conduct arrests or demand money over phone or video calls.",
      steps: [
        "Disconnect the voice or video call immediately. Do NOT stay on camera out of fear.",
        "Do NOT transfer any money for 'verification', 'RBI clearance', or 'bail', and never install screen-sharing apps (AnyDesk, TeamViewer).",
        "Inform a trusted family member or friend right away—scammers rely on keeping you isolated.",
        "Take screenshots of the caller's number, Skype/WhatsApp ID, and messages if safe to do so.",
        "Report the incident on https://cybercrime.gov.in or call 1930, and verify any real legal notice only at your local police station.",
      ],
    },
    secure_accounts: {
      title: "Step-by-Step Checklist to Secure Compromised Accounts",
      summary: "Follow this sequence to lock out attackers after suspected credential theft.",
      steps: [
        "Start with your primary Email account (since password resets go there): change to a strong unique password and sign out of all sessions.",
        "Enable Two-Factor Authentication (2FA) using an authenticator app rather than SMS wherever supported.",
        "Update passwords on banking, UPI, social media, and e-commerce accounts—never reuse passwords.",
        "Check email forwarding rules and connected third-party apps to ensure attackers didn't leave hidden access.",
        "Monitor credit reports and bank SMS alerts closely over the next 30 days.",
      ],
    },
    report_guide: {
      title: "How to File an Official Cybercrime Report (India)",
      summary: "Keep evidence ready before submitting on cybercrime.gov.in or calling 1930.",
      steps: [
        "Dial 1930 immediately for financial fraud so the I4C Citizen Financial Cyber Fraud Reporting System can place a hold on beneficiary accounts.",
        "Visit https://cybercrime.gov.in and choose 'Report Cyber Crime' (or 'Report Financial Fraud').",
        "Gather evidence: scammer phone number/handle, suspicious URL, bank transaction reference/UTR number, date/time, and uncropped screenshots.",
        "Save your Complaint Acknowledgement Number to track status and share with your bank branch.",
        "If outside India, contact your local national cybercrime portal and your card issuer's fraud department immediately.",
      ],
    },
  };

  let currentScanResult = null;
  let currentApkResult = null;
  let selectedChannel = "auto";
  let selectedApkFile = null;
  let sampleCycleIndex = 0;

  // Helpers
  const $ = (sel) => document.querySelector(sel);
  const $$ = (sel) => Array.from(document.querySelectorAll(sel));

  function escapeHtml(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function showToast(message, type = "info") {
    const container = $("#toast-container");
    const toast = document.createElement("div");
    toast.className = `toast ${type}`;
    toast.textContent = message;
    container.appendChild(toast);
    setTimeout(() => {
      toast.style.opacity = "0";
      toast.style.transform = "translateY(8px)";
      setTimeout(() => toast.remove(), 220);
    }, 3600);
  }

  function riskBadgeClass(level) {
    if (level === "HIGH RISK") return "high";
    if (level === "MEDIUM RISK") return "med";
    return "low";
  }

  function riskColorCss(level) {
    if (level === "HIGH RISK") return "var(--risk-high)";
    if (level === "MEDIUM RISK") return "var(--risk-med)";
    return "var(--risk-low)";
  }

  function updateStatsUI(stats) {
    if (!stats) return;
    $("#stat-total-scans").textContent = stats.total_scans ?? 0;
    $("#stat-high-risk").textContent = stats.high_risk_detected ?? 0;
    $("#stat-urls-scanned").textContent = stats.urls_scanned ?? 0;
    $("#stat-apks-inspected").textContent = stats.apks_inspected ?? 0;
  }

  async function fetchStatsAndHistory() {
    try {
      const res = await fetch("/api/history?limit=40");
      if (!res.ok) return;
      const data = await res.json();
      updateStatsUI(data.stats);
      renderHistoryTable(data.history || []);
    } catch {
      // Quiet fallback on initial load
    }
  }

  // Theme Toggle
  function initTheme() {
    const saved = localStorage.getItem("cybershield_theme") || "dark";
    document.documentElement.setAttribute("data-theme", saved);
    $("#theme-toggle").addEventListener("click", () => {
      const current = document.documentElement.getAttribute("data-theme");
      const next = current === "dark" ? "light" : "dark";
      document.documentElement.setAttribute("data-theme", next);
      localStorage.setItem("cybershield_theme", next);
      showToast(`Switched to ${next} mode`, "info");
    });
  }

  // Mobile Nav & Active Link Highlight
  function initNavigation() {
    const menuBtn = $("#mobile-menu-btn");
    const navLinks = $("#nav-links");
    menuBtn.addEventListener("click", () => {
      const open = navLinks.classList.toggle("open");
      menuBtn.setAttribute("aria-expanded", String(open));
    });

    $$(".nav-link").forEach((link) => {
      link.addEventListener("click", () => {
        navLinks.classList.remove("open");
        menuBtn.setAttribute("aria-expanded", "false");
        $$(".nav-link").forEach((l) => l.classList.remove("active"));
        link.classList.add("active");
      });
    });

    $("#hero-get-started").addEventListener("click", () => {
      setTimeout(() => $("#scanner-input").focus(), 400);
    });
  }

  // Message Scanner
  function initScanner() {
    const inputEl = $("#scanner-input");
    const counterEl = $("#char-counter");
    const validationEl = $("#scanner-validation-msg");
    const scanBtn = $("#scan-btn");
    const clearBtn = $("#clear-btn");
    const exampleBtn = $("#example-btn");
    const loader = $("#scan-loader");

    const updateCounter = () => {
      counterEl.textContent = `${inputEl.value.length.toLocaleString()} / 10,000 characters`;
      if (inputEl.value.trim()) validationEl.textContent = "";
    };
    inputEl.addEventListener("input", updateCounter);

    $$(".channel-pill").forEach((pill) => {
      pill.addEventListener("click", () => {
        $$(".channel-pill").forEach((p) => p.classList.remove("active"));
        pill.classList.add("active");
        selectedChannel = pill.dataset.channel || "auto";
      });
    });

    $$(".sample-chip").forEach((chip) => {
      chip.addEventListener("click", () => {
        const key = chip.dataset.sample;
        if (SAMPLE_MESSAGES[key]) {
          inputEl.value = SAMPLE_MESSAGES[key];
          updateCounter();
          inputEl.focus();
          showToast("Sample loaded — click Scan Message to inspect.", "info");
        }
      });
    });

    exampleBtn.addEventListener("click", () => {
      const keys = ["phishing_high", "arrest_high", "delivery_med", "safe_low"];
      const key = keys[sampleCycleIndex % keys.length];
      sampleCycleIndex += 1;
      inputEl.value = SAMPLE_MESSAGES[key];
      updateCounter();
      showToast("Example loaded. Click Scan Message to run analysis.", "info");
    });

    clearBtn.addEventListener("click", () => {
      inputEl.value = "";
      validationEl.textContent = "";
      updateCounter();
      currentScanResult = null;
      $("#result-content").classList.add("hidden");
      $("#result-empty").classList.remove("hidden");
      showToast("Scanner cleared.", "info");
    });

    scanBtn.addEventListener("click", async () => {
      const content = inputEl.value.trim();
      if (!content) {
        validationEl.textContent = "Please paste a message, email, or URL before scanning.";
        inputEl.focus();
        showToast("Input cannot be empty.", "error");
        return;
      }

      validationEl.textContent = "";
      scanBtn.disabled = true;
      loader.classList.remove("hidden");

      try {
        const response = await fetch("/api/scan", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ content, scan_type: selectedChannel }),
        });
        const data = await response.json();
        if (!response.ok) {
          throw new Error(data.error || "Scan failed.");
        }

        currentScanResult = data.result;
        renderScanResult(data.result);
        updateStatsUI(data.stats);
        fetchStatsAndHistory();
        showToast(`Scan complete: ${data.result.risk_level} (${data.result.risk_score}/100)`, data.result.risk_level === "HIGH RISK" ? "error" : "success");
      } catch (err) {
        validationEl.textContent = err.message;
        showToast(err.message, "error");
      } finally {
        scanBtn.disabled = false;
        loader.classList.add("hidden");
      }
    });

    $("#copy-result-btn").addEventListener("click", async () => {
      if (!currentScanResult) return;
      const lines = [
        `CyberShield AI Scan Report`,
        `Risk Score: ${currentScanResult.risk_score}/100 (${currentScanResult.risk_level})`,
        `Summary: ${currentScanResult.summary_notice}`,
        `Detected Threats: ${(currentScanResult.detected_threats || []).join(", ") || "None"}`,
        `Suspicious Keywords: ${(currentScanResult.suspicious_keywords || []).join(", ") || "None"}`,
        `Reasons:\n- ${(currentScanResult.reasons || []).join("\n- ")}`,
        `Recommended Actions:\n- ${(currentScanResult.recommended_actions || []).join("\n- ")}`,
      ].join("\n\n");

      try {
        await navigator.clipboard.writeText(lines);
        showToast("Scan results copied to clipboard.", "success");
      } catch {
        showToast("Clipboard permission denied by browser.", "error");
      }
    });

    $("#download-pdf-btn").addEventListener("click", () => {
      if (!currentScanResult) return;
      downloadPdfReport(currentScanResult);
    });
  }

  function animateCounter(el, target) {
    const start = 0;
    const duration = 650;
    const startTime = performance.now();
    const step = (now) => {
      const progress = Math.min((now - startTime) / duration, 1);
      const eased = 1 - Math.pow(1 - progress, 3);
      const val = Math.round(start + (target - start) * eased);
      el.textContent = String(val);
      $("#result-score-pct").textContent = `${val}%`;
      if (progress < 1) requestAnimationFrame(step);
    };
    requestAnimationFrame(step);
  }

  function renderScanResult(result) {
    $("#result-empty").classList.add("hidden");
    $("#result-content").classList.remove("hidden");

    const score = Number(result.risk_score || 0);
    const level = result.risk_level || "LOW RISK";
    const circumference = 2 * Math.PI * 58; // 364.42
    const gauge = $("#gauge-progress");
    gauge.style.stroke = riskColorCss(level);
    gauge.style.strokeDasharray = String(circumference);
    gauge.style.strokeDashoffset = String(circumference - (score / 100) * circumference);

    animateCounter($("#result-score-num"), score);

    const badge = $("#result-risk-badge");
    badge.className = `risk-badge ${riskBadgeClass(level)}`;
    badge.textContent = level;

    $("#result-type-tag").textContent = (result.scan_type || "message").toUpperCase();
    $("#result-summary-notice").textContent = result.summary_notice || "";

    // Sub-scores
    const bd = result.breakdown || {};
    const setBar = (idPrefix, val, maxVal) => {
      const v = Number(val || 0);
      $(`#${idPrefix}`).textContent = `${v} pts`;
      $(`#${idPrefix}-bar`).style.width = `${Math.min(100, Math.round((v / maxVal) * 100))}%`;
    };
    setBar("bd-phishing", bd.phishing_score, 60);
    setBar("bd-url", bd.url_score, 65);
    setBar("bd-arrest", bd.digital_arrest_score, 85);
    setBar("bd-keywords", bd.keyword_score, 45);

    // Threats
    const threatsEl = $("#result-threats");
    threatsEl.innerHTML = (result.detected_threats || []).length
      ? result.detected_threats.map((t) => `<span class="tag-chip danger">${escapeHtml(t)}</span>`).join("")
      : `<span class="tag-chip neutral">No matching threat category</span>`;

    // Keywords
    const kwEl = $("#result-keywords");
    kwEl.innerHTML = (result.suspicious_keywords || []).length
      ? result.suspicious_keywords.map((k) => `<span class="tag-chip">${escapeHtml(k)}</span>`).join("")
      : `<span class="tag-chip neutral">No high-risk keywords matched</span>`;

    // URLs (always inert text, never clickable)
    const urlsBlock = $("#result-urls-block");
    const urlsEl = $("#result-urls");
    const urls = result.suspicious_urls || [];
    if (urls.length) {
      urlsBlock.classList.remove("hidden");
      urlsEl.innerHTML = urls
        .map((u) => {
          const flagsHtml = (u.flags || []).length
            ? u.flags.map((f) => `<span class="tag-chip danger">${escapeHtml(f)}</span>`).join("")
            : `<span class="tag-chip neutral">No heuristic URL flags matched</span>`;
          const noteHtml = u.https_note ? `<p class="url-note">${escapeHtml(u.https_note)}</p>` : "";
          return `
            <div class="url-item">
              <code class="url-code">${escapeHtml(u.url)}</code>
              <div class="url-flags">${flagsHtml}</div>
              ${noteHtml}
            </div>
          `;
        })
        .join("");
    } else {
      urlsBlock.classList.add("hidden");
      urlsEl.innerHTML = "";
    }

    // Reasons
    $("#result-reasons").innerHTML = (result.reasons || [])
      .map((r) => `<li>${escapeHtml(r)}</li>`)
      .join("");

    // Recommended actions
    $("#result-actions").innerHTML = (result.recommended_actions || [])
      .map((a) => `<li>${escapeHtml(a)}</li>`)
      .join("");

    $("#result-disclaimer").textContent = result.disclaimer || "";
  }

  async function downloadPdfReport(reportObj) {
    try {
      let response;
      if (reportObj.scan_id) {
        response = await fetch(`/api/history/${reportObj.scan_id}/pdf`);
      } else {
        response = await fetch("/api/report/pdf", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(reportObj),
        });
      }
      if (!response.ok) throw new Error("Could not generate PDF report.");
      const blob = await response.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = reportObj.scan_id
        ? `CyberShield-Scan-Report-${reportObj.scan_id}.pdf`
        : "CyberShield-Scan-Report.pdf";
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      showToast("PDF scan report downloaded.", "success");
    } catch (err) {
      showToast(err.message, "error");
    }
  }

  // APK Inspector
  function initApkInspector() {
    const dropzone = $("#apk-form");
    const fileInput = $("#apk-file-input");
    const browseBtn = $("#apk-browse-btn");
    const selectedNameEl = $("#apk-selected-name");
    const scanBtn = $("#apk-scan-btn");
    const demoBtn = $("#apk-demo-btn");
    const loader = $("#apk-loader");

    const setFile = (file) => {
      if (!file) return;
      if (!file.name.toLowerCase().endsWith(".apk")) {
        showToast("Please select a valid .apk file.", "error");
        return;
      }
      selectedApkFile = file;
      selectedNameEl.textContent = `${file.name} (${(file.size / 1024).toFixed(1)} KB)`;
    };

    browseBtn.addEventListener("click", () => fileInput.click());
    fileInput.addEventListener("change", () => setFile(fileInput.files[0]));

    ["dragenter", "dragover"].forEach((evt) => {
      dropzone.addEventListener(evt, (e) => {
        e.preventDefault();
        dropzone.classList.add("drag-over");
      });
    });
    ["dragleave", "drop"].forEach((evt) => {
      dropzone.addEventListener(evt, (e) => {
        e.preventDefault();
        dropzone.classList.remove("drag-over");
      });
    });
    dropzone.addEventListener("drop", (e) => {
      const file = e.dataTransfer?.files?.[0];
      setFile(file);
    });

    dropzone.addEventListener("submit", async (e) => {
      e.preventDefault();
      if (!selectedApkFile) {
        showToast("Select an .apk file or click Test Demo APK.", "error");
        return;
      }

      const formData = new FormData();
      formData.append("file", selectedApkFile);

      scanBtn.disabled = true;
      demoBtn.disabled = true;
      loader.classList.remove("hidden");

      try {
        const res = await fetch("/api/scan-apk", { method: "POST", body: formData });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || "APK inspection failed.");

        currentApkResult = data.result;
        renderApkResult(data.result);
        updateStatsUI(data.stats);
        fetchStatsAndHistory();
        showToast("APK static inspection completed.", "success");
      } catch (err) {
        showToast(err.message, "error");
      } finally {
        scanBtn.disabled = false;
        demoBtn.disabled = false;
        loader.classList.add("hidden");
      }
    });

    demoBtn.addEventListener("click", async () => {
      scanBtn.disabled = true;
      demoBtn.disabled = true;
      loader.classList.remove("hidden");

      try {
        const res = await fetch("/api/scan-apk/demo", { method: "POST" });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || "Demo APK scan failed.");

        selectedNameEl.textContent = "BankKYC_Update_Demo.apk (Educational Test Sample)";
        currentApkResult = data.result;
        renderApkResult(data.result);
        updateStatsUI(data.stats);
        fetchStatsAndHistory();
        showToast("Demo APK statically inspected via backend AXML parser.", "success");
      } catch (err) {
        showToast(err.message, "error");
      } finally {
        scanBtn.disabled = false;
        demoBtn.disabled = false;
        loader.classList.add("hidden");
      }
    });

    $("#copy-sha-btn").addEventListener("click", async () => {
      if (!currentApkResult?.sha256) return;
      try {
        await navigator.clipboard.writeText(currentApkResult.sha256);
        showToast("SHA-256 hash copied.", "success");
      } catch {
        showToast("Could not copy hash.", "error");
      }
    });

    $("#apk-pdf-btn").addEventListener("click", () => {
      if (currentApkResult) downloadPdfReport(currentApkResult);
    });
  }

  function renderApkResult(res) {
    $("#apk-result-panel").classList.remove("hidden");

    const badge = $("#apk-risk-badge");
    badge.className = `risk-badge ${riskBadgeClass(res.risk_level)}`;
    badge.textContent = res.risk_level;
    $("#apk-risk-score-chip").textContent = `Score: ${res.risk_score}/100`;

    const warnBanner = $("#apk-warning-banner");
    if ((res.warnings || []).length) {
      warnBanner.classList.remove("hidden");
      warnBanner.innerHTML = res.warnings.map((w) => `<div>${escapeHtml(w)}</div>`).join("");
    } else {
      warnBanner.classList.add("hidden");
      warnBanner.innerHTML = "";
    }

    $("#apk-meta-name").textContent = res.file_name || "-";
    $("#apk-meta-size").textContent = res.file_size_display || "-";
    $("#apk-meta-type").textContent = res.file_type || "-";
    $("#apk-meta-pkg").textContent = res.package_hint || "Unknown";
    $("#apk-meta-sha256").textContent = res.sha256 || "-";

    const st = res.structure || {};
    $("#apk-structure-chips").innerHTML = [
      `ZIP Header: ${st.valid_zip ? "Valid" : "Invalid"}`,
      `AndroidManifest.xml: ${st.manifest_present ? "Present" : "Missing"}`,
      `DEX Files: ${st.dex_count ?? 0}`,
      `Native Libs: ${st.native_libs_count ?? 0}`,
      `META-INF Sig: ${st.meta_inf_signature_present ? "Present" : "Not in META-INF"}`,
    ]
      .map((label) => `<span class="meta-chip">${escapeHtml(label)}</span>`)
      .join("");

    const perms = res.permissions || [];
    $("#apk-perm-count").textContent = String(perms.length);
    $("#apk-permissions-list").innerHTML = perms.length
      ? perms
          .map(
            (p) => `
          <div class="apk-perm-row">
            <span class="sev-pill ${escapeHtml((p.severity || "standard").toLowerCase())}">${escapeHtml(p.severity)}</span>
            <div>
              <code>${escapeHtml(p.permission)}</code>
              <p>${escapeHtml(p.description)}</p>
            </div>
          </div>`
          )
          .join("")
      : `<p class="muted-text">No explicit android.permission entries extracted from manifest string pool.</p>`;

    $("#apk-limitations-box").textContent = res.limitations_notice || "";
  }

  // Scan History
  function initHistory() {
    $("#refresh-history-btn").addEventListener("click", () => {
      fetchStatsAndHistory();
      showToast("Scan history refreshed.", "info");
    });

    $("#clear-history-btn").addEventListener("click", async () => {
      if (!confirm("Clear all saved scan history records from the database?")) return;
      try {
        const res = await fetch("/api/history", { method: "DELETE" });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || "Failed to clear history.");
        updateStatsUI(data.stats);
        renderHistoryTable([]);
        showToast(`Cleared ${data.removed_count ?? 0} scan record(s).`, "success");
      } catch (err) {
        showToast(err.message, "error");
      }
    });
  }

  function renderHistoryTable(items) {
    const tbody = $("#history-tbody");
    if (!items.length) {
      tbody.innerHTML = `<tr><td colspan="6" class="empty-table-cell">No scans recorded yet. Run a message, URL, or APK scan to see history here.</td></tr>`;
      return;
    }

    tbody.innerHTML = items
      .map(
        (row) => `
      <tr>
        <td>${escapeHtml(row.created_at)}</td>
        <td><span class="meta-chip">${escapeHtml((row.scan_type || "message").toUpperCase())}</span></td>
        <td class="preview-cell" title="${escapeHtml(row.content_preview)}">${escapeHtml(row.content_preview)}</td>
        <td><strong>${escapeHtml(row.risk_score)}/100</strong></td>
        <td><span class="risk-badge ${riskBadgeClass(row.risk_level)}">${escapeHtml(row.risk_level)}</span></td>
        <td>
          <div class="history-actions">
            <button type="button" class="btn btn-outline btn-sm hist-view-btn" data-id="${row.id}">View</button>
            <a class="btn btn-ghost btn-sm" href="/api/history/${row.id}/pdf">PDF</a>
            <button type="button" class="btn btn-danger-outline btn-sm hist-del-btn" data-id="${row.id}">Delete</button>
          </div>
        </td>
      </tr>`
      )
      .join("");

    $$(".hist-view-btn").forEach((btn) => {
      btn.addEventListener("click", () => viewHistoryItem(btn.dataset.id));
    });
    $$(".hist-del-btn").forEach((btn) => {
      btn.addEventListener("click", () => deleteHistoryItem(btn.dataset.id));
    });
  }

  async function viewHistoryItem(scanId) {
    try {
      const res = await fetch(`/api/history/${scanId}`);
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "Could not load record.");
      const rec = data.record;
      const r = rec.result;
      const bodyHtml = `
        <p><strong>Timestamp:</strong> ${escapeHtml(rec.created_at)}</p>
        <p><strong>Risk Score:</strong> ${escapeHtml(r.risk_score)}/100 (${escapeHtml(r.risk_level)})</p>
        <p><strong>Masked Preview:</strong> <code>${escapeHtml(rec.content_preview)}</code></p>
        <h4>Findings / Reasons</h4>
        <ul>${(r.reasons || []).map((x) => `<li>${escapeHtml(x)}</li>`).join("")}</ul>
        <h4>Recommended Safety Actions</h4>
        <ul>${(r.recommended_actions || []).map((x) => `<li>${escapeHtml(x)}</li>`).join("")}</ul>
      `;
      openModal({
        eyebrow: `${(rec.scan_type || "message").toUpperCase()} SCAN #${rec.id}`,
        title: `${r.risk_level} — ${r.risk_score}/100`,
        bodyHtml,
        footerHtml: `<a class="btn btn-primary btn-sm" href="/api/history/${rec.id}/pdf">Download PDF Report</a>`,
      });
    } catch (err) {
      showToast(err.message, "error");
    }
  }

  async function deleteHistoryItem(scanId) {
    try {
      const res = await fetch(`/api/history/${scanId}`, { method: "DELETE" });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "Delete failed.");
      updateStatsUI(data.stats);
      fetchStatsAndHistory();
      showToast("Scan record deleted.", "success");
    } catch (err) {
      showToast(err.message, "error");
    }
  }

  // Threat Modals
  function initThreatModals() {
    $$(".learn-more-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        const key = btn.dataset.threat;
        const info = THREAT_DETAILS[key];
        if (!info) return;

        const bodyHtml = `
          <p>${escapeHtml(info.description)}</p>
          <h4>Common Attacker Tactics</h4>
          <ul>${info.tactics.map((t) => `<li>${escapeHtml(t)}</li>`).join("")}</ul>
          <h4>Realistic Educational Example</h4>
          <div class="threat-example-box"><p>${escapeHtml(info.example)}</p></div>
          <h4>How to Stay Protected</h4>
          <ul>${info.safetySteps.map((s) => `<li>${escapeHtml(s)}</li>`).join("")}</ul>
        `;

        const footerHtml = info.sampleKey
          ? `<button type="button" class="btn btn-primary btn-sm" id="modal-test-sample-btn">Test Example in Scanner</button>`
          : `<a href="#apk-inspector" class="btn btn-primary btn-sm" id="modal-go-apk-btn">Open APK Inspector</a>`;

        openModal({
          eyebrow: info.eyebrow,
          title: info.title,
          bodyHtml,
          footerHtml,
        });

        const testBtn = $("#modal-test-sample-btn");
        if (testBtn) {
          testBtn.addEventListener("click", () => {
            closeModal();
            $("#scanner-input").value = SAMPLE_MESSAGES[info.sampleKey];
            $("#char-counter").textContent = `${$("#scanner-input").value.length.toLocaleString()} / 10,000 characters`;
            $("#scanner").scrollIntoView({ behavior: "smooth" });
            showToast("Threat example loaded into Scanner.", "info");
          });
        }
        const apkBtn = $("#modal-go-apk-btn");
        if (apkBtn) {
          apkBtn.addEventListener("click", closeModal);
        }
      });
    });

    $("#modal-close-btn").addEventListener("click", closeModal);
    $("#app-modal").addEventListener("click", (e) => {
      if (e.target.id === "app-modal") closeModal();
    });
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape" && !$("#app-modal").classList.contains("hidden")) {
        closeModal();
      }
    });
  }

  function openModal({ eyebrow, title, bodyHtml, footerHtml = "" }) {
    $("#modal-eyebrow").textContent = eyebrow;
    $("#modal-title").textContent = title;
    $("#modal-body").innerHTML = bodyHtml;
    $("#modal-footer").innerHTML = `${footerHtml}<button type="button" class="btn btn-ghost btn-sm" id="modal-done-btn">Close</button>`;
    $("#modal-done-btn").addEventListener("click", closeModal);
    $("#app-modal").classList.remove("hidden");
  }

  function closeModal() {
    $("#app-modal").classList.add("hidden");
  }

  // Emergency Playbook Tabs
  function initEmergencyTabs() {
    const renderTab = (key) => {
      const pb = EMERGENCY_PLAYBOOKS[key];
      if (!pb) return;
      $("#em-panel-content").innerHTML = `
        <h3>${escapeHtml(pb.title)}</h3>
        <p>${escapeHtml(pb.summary)}</p>
        <ol class="em-steps">${pb.steps.map((s) => `<li>${escapeHtml(s)}</li>`).join("")}</ol>
      `;
    };

    renderTab("clicked_link");

    $$(".em-tab").forEach((tab) => {
      tab.addEventListener("click", () => {
        $$(".em-tab").forEach((t) => {
          t.classList.remove("active");
          t.setAttribute("aria-selected", "false");
        });
        tab.classList.add("active");
        tab.setAttribute("aria-selected", "true");
        renderTab(tab.dataset.em);
      });
    });
  }

  // FAQ Accordions
  function initFaq() {
    $$(".faq-q").forEach((btn) => {
      btn.addEventListener("click", () => {
        const item = btn.closest(".faq-item");
        const isOpen = item.classList.toggle("open");
        btn.setAttribute("aria-expanded", String(isOpen));
      });
    });
  }

  // Contact Form
  function initContactForm() {
    const form = $("#contact-form");
    const submitBtn = $("#contact-submit-btn");

    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      const name = $("#contact-name").value.trim();
      const email = $("#contact-email").value.trim();
      const subject = $("#contact-subject").value.trim();
      const message = $("#contact-message").value.trim();

      if (name.length < 2) {
        showToast("Please enter your name (at least 2 characters).", "error");
        return;
      }
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
        showToast("Please enter a valid email address.", "error");
        return;
      }
      if (message.length < 10) {
        showToast("Message must be at least 10 characters long.", "error");
        return;
      }

      submitBtn.disabled = true;
      try {
        const res = await fetch("/api/contact", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ name, email, subject, message }),
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || "Could not submit feedback.");
        form.reset();
        showToast(data.message || "Feedback submitted!", "success");
      } catch (err) {
        showToast(err.message, "error");
      } finally {
        submitBtn.disabled = false;
      }
    });
  }

  // Boot
  document.addEventListener("DOMContentLoaded", () => {
    initTheme();
    initNavigation();
    initScanner();
    initApkInspector();
    initHistory();
    initThreatModals();
    initEmergencyTabs();
    initFaq();
    initContactForm();
    fetchStatsAndHistory();
  });
})();
