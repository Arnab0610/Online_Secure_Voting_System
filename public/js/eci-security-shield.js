(function () {
  'use strict';

  if (window.__ECI_SECURITY_SHIELD_ACTIVE__) {
    return;
  }
  window.__ECI_SECURITY_SHIELD_ACTIVE__ = true;

  var metaEl = document.querySelector('meta[name="eci-shield"]');
  var watermarkText = (metaEl && metaEl.getAttribute('data-wm')) || 'ECI PROTECTED SESSION';
  var traceId = (metaEl && metaEl.getAttribute('data-trace')) || 'ECI-SEC';
  var sensitivity = (metaEl && metaEl.getAttribute('data-sensitivity')) || 'standard';
  var lang = (metaEl && metaEl.getAttribute('data-lang')) === 'en' ? 'en' : 'bn';
  var isTopWindow = false;
  try {
    isTopWindow = window.self === window.top;
  } catch (_err) {
    isTopWindow = false;
  }

  var COPY = {
    bn: {
      title: 'নিরাপত্তা সুরক্ষা সক্রিয় — স্ক্রিন ক্যাপচার নিষিদ্ধ',
      resume: 'সুরক্ষিত সেশন পুনরায় চালু করুন',
      tracePrefix: 'সেশন ট্রেস আইডি:',
      printHeading: 'প্রিন্ট ও PDF সংরক্ষণ নিষিদ্ধ — ECI সিকিউরিটি শিল্ড',
      printDesc:
        'নির্বাচনী গোপনীয়তা রক্ষার্থে এই পোর্টালের কোনো পৃষ্ঠা প্রিন্ট, PDF সেভ বা স্ক্রিন ক্যাপচার করা সম্পূর্ণ নিষিদ্ধ।',
      reasons: {
        PRINT_SCREEN: 'স্ক্রিনশট নেওয়ার চেষ্টা শনাক্ত হয়েছে এবং তাৎক্ষণিকভাবে ব্লক করা হয়েছে।',
        CAPTURE_SHORTCUT: 'স্ক্রিনশট বা স্ক্রিন রেকর্ডিং শর্টকাট ব্লক করা হয়েছে।',
        SCREEN_RECORDING_API: 'ব্রাউজার স্ক্রিন রেকর্ডিং / স্ক্রিন শেয়ারিং অনুমতি প্রত্যাখ্যান করা হয়েছে।',
        PRINT_ATTEMPT: 'পৃষ্ঠা প্রিন্ট বা PDF হিসেবে সংরক্ষণ করা নিরাপত্তা নীতির কারণে নিষিদ্ধ।',
        DEVTOOLS_SHORTCUT: 'ডেভেলপার টুলস / ইনস্পেক্টর অ্যাক্সেস ব্লক করা হয়েছে।',
        DEVTOOLS_OPEN: 'ডেভেলপার টুলস খোলা থাকায় সুরক্ষা পর্দা সক্রিয় করা হয়েছে।',
        VIEW_SOURCE: 'সোর্স কোড দেখা নিরাপত্তা নীতির কারণে নিষিদ্ধ।',
        DOM_TAMPER: 'সুরক্ষা স্তরে অননুমোদিত পরিবর্তনের চেষ্টা শনাক্ত করা হয়েছে।',
        CANVAS_CAPTURE_BLOCKED: 'মিডিয়া/ক্যানভাস স্ট্রিম ক্যাপচার ব্লক করা হয়েছে।',
        PRIVACY_CURTAIN: 'ট্যাব বা উইন্ডো পরিবর্তনের কারণে স্বয়ংক্রিয় গোপনীয়তা পর্দা সক্রিয় রয়েছে।',
      },
      toasts: {
        CONTEXT_MENU: 'নিরাপত্তার কারণে রাইট-ক্লিক মেনু নিষ্ক্রিয় করা হয়েছে।',
        COPY_ATTEMPT: 'সুরক্ষিত তথ্য কপি বা কাট করা নিষিদ্ধ।',
        SAVE_PAGE: 'নিরাপত্তার কারণে ওয়েবপেজ সেভ করা নিষিদ্ধ।',
      },
    },
    en: {
      title: 'Security Shield Active — Screen Capture Blocked',
      resume: 'Resume Protected Session',
      tracePrefix: 'Session Trace ID:',
      printHeading: 'Printing & PDF Export Disabled — ECI Security Shield',
      printDesc:
        'To protect electoral confidentiality, printing, saving as PDF, and screen capture are disabled across this portal.',
      reasons: {
        PRINT_SCREEN: 'A screenshot attempt was detected and immediately blocked.',
        CAPTURE_SHORTCUT: 'Screenshot or screen-recording shortcut blocked by ECI Shield.',
        SCREEN_RECORDING_API: 'Browser screen recording and screen sharing have been denied.',
        PRINT_ATTEMPT: 'Printing and saving pages to PDF are blocked by security policy.',
        DEVTOOLS_SHORTCUT: 'Developer tools and page inspection shortcuts are restricted.',
        DEVTOOLS_OPEN: 'Privacy curtain engaged while browser developer tools are open.',
        VIEW_SOURCE: 'Viewing page source is restricted by security policy.',
        DOM_TAMPER: 'Unauthorized attempt to tamper with the security overlay was blocked.',
        CANVAS_CAPTURE_BLOCKED: 'Media or canvas stream capture was blocked.',
        PRIVACY_CURTAIN: 'Automatic privacy curtain active while window or tab is inactive.',
      },
      toasts: {
        CONTEXT_MENU: 'Right-click menu is disabled by ECI Security Shield.',
        COPY_ATTEMPT: 'Copying protected portal content is disabled.',
        SAVE_PAGE: 'Saving this protected page is disabled.',
      },
    },
  };

  var texts = COPY[lang] || COPY.bn;
  var activeViolationLock = false;
  var lastReportedAt = Object.create(null);
  var toastTimer = null;
  var isRebuildingOverlay = false;

  function isEditableTarget(target) {
    if (!target || target.nodeType !== 1) return false;
    var tag = target.tagName;
    if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') return true;
    if (target.isContentEditable) return true;
    return false;
  }

  function reportViolation(type, detail) {
    var now = Date.now();
    if (lastReportedAt[type] && now - lastReportedAt[type] < 5000) {
      return;
    }
    lastReportedAt[type] = now;

    try {
      var payload = JSON.stringify({
        type: type,
        pagePath: window.location.pathname || '/',
        detail: detail || type,
      });
      if (typeof window.fetch === 'function') {
        window
          .fetch('/security/report-violation', {
            method: 'POST',
            headers: {
              'Content-Type': 'application/json',
              'X-Requested-With': 'ECI-Shield',
            },
            credentials: 'same-origin',
            keepalive: true,
            body: payload,
          })
          .catch(function () {
            // Silently ignore network errors on telemetry
          });
      }
    } catch (_err) {
      // Ignore telemetry failures
    }
  }

  function poisonClipboard() {
    try {
      if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
        navigator.clipboard
          .writeText('ECI Security Shield: Screen capture is prohibited. (' + traceId + ')')
          .catch(function () {
            // Clipboard permission may not be granted; ignore cleanly
          });
      }
    } catch (_err) {
      // Ignore clipboard failures
    }
  }

  function showToast(msg) {
    var toastEl = document.getElementById('eci-sec-toast');
    if (!toastEl) return;
    toastEl.textContent = msg;
    toastEl.classList.add('visible');
    if (toastTimer) {
      window.clearTimeout(toastTimer);
    }
    toastTimer = window.setTimeout(function () {
      toastEl.classList.remove('visible');
    }, 2600);
  }

  function createWatermarkDataUrl() {
    try {
      var canvas = document.createElement('canvas');
      canvas.width = 360;
      canvas.height = 200;
      var ctx = canvas.getContext('2d');
      if (!ctx) return '';

      var now = new Date();
      var hh = String(now.getHours()).padStart(2, '0');
      var mm = String(now.getMinutes()).padStart(2, '0');
      var stamp = watermarkText + ' · ' + hh + ':' + mm;

      ctx.clearRect(0, 0, canvas.width, canvas.height);
      ctx.save();
      ctx.translate(180, 100);
      ctx.rotate((-24 * Math.PI) / 180);
      ctx.font = '700 13px "Plus Jakarta Sans", system-ui, sans-serif';
      ctx.fillStyle = '#94a3b8';
      ctx.textAlign = 'center';
      ctx.fillText(stamp, 0, 0);
      ctx.restore();
      return canvas.toDataURL('image/png');
    } catch (_err) {
      return '';
    }
  }

  function buildShieldIconSvg() {
    var ns = 'http://www.w3.org/2000/svg';
    var svg = document.createElementNS(ns, 'svg');
    svg.setAttribute('width', '28');
    svg.setAttribute('height', '28');
    svg.setAttribute('viewBox', '0 0 24 24');
    svg.setAttribute('fill', 'none');
    svg.setAttribute('stroke', 'currentColor');
    svg.setAttribute('stroke-width', '2');
    svg.setAttribute('stroke-linecap', 'round');
    svg.setAttribute('stroke-linejoin', 'round');

    var path1 = document.createElementNS(ns, 'path');
    path1.setAttribute('d', 'M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z');
    var path2 = document.createElementNS(ns, 'line');
    path2.setAttribute('x1', '9');
    path2.setAttribute('y1', '9');
    path2.setAttribute('x2', '15');
    path2.setAttribute('y2', '15');
    var path3 = document.createElementNS(ns, 'line');
    path3.setAttribute('x1', '15');
    path3.setAttribute('y1', '9');
    path3.setAttribute('x2', '9');
    path3.setAttribute('y2', '15');

    svg.appendChild(path1);
    svg.appendChild(path2);
    svg.appendChild(path3);
    return svg;
  }

  function ensureShieldElements() {
    if (!document.body) return;
    isRebuildingOverlay = true;
    try {
      // 1. Forensic Watermark Overlay
      var wm = document.getElementById('eci-sec-watermark');
      if (!wm) {
        wm = document.createElement('div');
        wm.id = 'eci-sec-watermark';
        wm.setAttribute('aria-hidden', 'true');
        wm.setAttribute('data-sensitivity', sensitivity);
        document.body.appendChild(wm);
      }
      var dataUrl = createWatermarkDataUrl();
      if (dataUrl) {
        wm.style.backgroundImage = 'url("' + dataUrl + '")';
      }

      // 2. Privacy Blackout Curtain
      var curtain = document.getElementById('eci-sec-curtain');
      if (!curtain) {
        curtain = document.createElement('div');
        curtain.id = 'eci-sec-curtain';
        curtain.setAttribute('role', 'alertdialog');
        curtain.setAttribute('aria-modal', 'true');
        curtain.setAttribute('aria-labelledby', 'eci-curtain-title');

        var card = document.createElement('div');
        card.className = 'eci-curtain-card';

        var iconBox = document.createElement('div');
        iconBox.className = 'eci-curtain-icon';
        iconBox.appendChild(buildShieldIconSvg());

        var titleEl = document.createElement('h2');
        titleEl.id = 'eci-curtain-title';
        titleEl.className = 'eci-curtain-title';
        titleEl.textContent = texts.title;

        var reasonEl = document.createElement('p');
        reasonEl.id = 'eci-curtain-reason';
        reasonEl.className = 'eci-curtain-reason';
        reasonEl.textContent = texts.reasons.PRIVACY_CURTAIN;

        var traceEl = document.createElement('div');
        traceEl.className = 'eci-curtain-trace';
        traceEl.textContent = texts.tracePrefix + ' ' + traceId;

        var btn = document.createElement('button');
        btn.type = 'button';
        btn.id = 'eci-curtain-resume';
        btn.className = 'eci-curtain-btn';
        btn.textContent = texts.resume;
        btn.addEventListener('click', function () {
          activeViolationLock = false;
          document.documentElement.classList.remove('eci-shield-locked');
        });

        card.appendChild(iconBox);
        card.appendChild(titleEl);
        card.appendChild(reasonEl);
        card.appendChild(traceEl);
        card.appendChild(btn);
        curtain.appendChild(card);
        document.body.appendChild(curtain);
      }

      // 3. Print / Save-as-PDF Replacement Block
      var printBlock = document.getElementById('eci-sec-print-block');
      if (!printBlock) {
        printBlock = document.createElement('div');
        printBlock.id = 'eci-sec-print-block';
        printBlock.setAttribute('aria-hidden', 'true');

        var pBox = document.createElement('div');
        pBox.className = 'eci-print-box';

        var pHeading = document.createElement('h1');
        pHeading.textContent = texts.printHeading;

        var pDesc = document.createElement('p');
        pDesc.textContent = texts.printDesc;

        var pTrace = document.createElement('p');
        pTrace.textContent = texts.tracePrefix + ' ' + traceId;

        pBox.appendChild(pHeading);
        pBox.appendChild(pDesc);
        pBox.appendChild(pTrace);
        printBlock.appendChild(pBox);
        document.body.appendChild(printBlock);
      }

      // 4. Ephemeral Security Toast
      var toast = document.getElementById('eci-sec-toast');
      if (!toast) {
        toast = document.createElement('div');
        toast.id = 'eci-sec-toast';
        toast.setAttribute('role', 'status');
        toast.setAttribute('aria-live', 'polite');
        document.body.appendChild(toast);
      }
    } finally {
      isRebuildingOverlay = false;
    }
  }

  function engageCurtain(reasonKey, requireManualResume, shouldReport, detail) {
    ensureShieldElements();
    var reasonEl = document.getElementById('eci-curtain-reason');
    var resumeBtn = document.getElementById('eci-curtain-resume');

    if (reasonEl) {
      reasonEl.textContent = texts.reasons[reasonKey] || texts.reasons.PRIVACY_CURTAIN;
    }
    if (resumeBtn) {
      resumeBtn.style.display = requireManualResume ? 'inline-flex' : 'none';
    }
    if (requireManualResume) {
      activeViolationLock = true;
    }

    document.documentElement.classList.add('eci-shield-locked');

    if (shouldReport) {
      reportViolation(reasonKey, detail || reasonKey);
    }
  }

  function releasePassiveCurtain() {
    if (activeViolationLock) return;
    document.documentElement.classList.remove('eci-shield-locked');
  }

  function hardenCaptureApis() {
    // 1. Block navigator.mediaDevices.getDisplayMedia (browser screen recording/sharing)
    try {
      if (navigator.mediaDevices) {
        var blockedDisplayMedia = function () {
          engageCurtain('SCREEN_RECORDING_API', true, true, 'getDisplayMedia invoked');
          return Promise.reject(
            new DOMException('Screen recording is disabled by ECI Security Shield.', 'NotAllowedError')
          );
        };
        try {
          Object.defineProperty(navigator.mediaDevices, 'getDisplayMedia', {
            value: blockedDisplayMedia,
            writable: false,
            configurable: false,
          });
        } catch (_defErr) {
          navigator.mediaDevices.getDisplayMedia = blockedDisplayMedia;
        }
      }
      if (typeof navigator.getDisplayMedia === 'function') {
        navigator.getDisplayMedia = function () {
          engageCurtain('SCREEN_RECORDING_API', true, true, 'legacy getDisplayMedia invoked');
          return Promise.reject(
            new DOMException('Screen recording is disabled by ECI Security Shield.', 'NotAllowedError')
          );
        };
      }
    } catch (_err) {
      // Ignore browser-locked navigator properties
    }

    // 2. Block window.print() (prevents programmatic PDF/print capture)
    try {
      var blockedPrint = function () {
        engageCurtain('PRINT_ATTEMPT', true, true, 'window.print blocked');
      };
      Object.defineProperty(window, 'print', {
        value: blockedPrint,
        writable: false,
        configurable: false,
      });
    } catch (_err) {
      try {
        window.print = function () {
          engageCurtain('PRINT_ATTEMPT', true, true, 'window.print blocked');
        };
      } catch (_err2) {
        // Ignore
      }
    }

    // 3. Block HTMLCanvasElement.prototype.captureStream & HTMLMediaElement.prototype.captureStream
    try {
      if (window.HTMLCanvasElement && window.HTMLCanvasElement.prototype.captureStream) {
        Object.defineProperty(window.HTMLCanvasElement.prototype, 'captureStream', {
          value: function () {
            engageCurtain('CANVAS_CAPTURE_BLOCKED', true, true, 'canvas.captureStream blocked');
            throw new DOMException('Canvas stream capture is blocked by ECI Security Shield.', 'SecurityError');
          },
          writable: false,
          configurable: false,
        });
      }
      if (window.HTMLMediaElement && window.HTMLMediaElement.prototype.captureStream) {
        Object.defineProperty(window.HTMLMediaElement.prototype, 'captureStream', {
          value: function () {
            engageCurtain('CANVAS_CAPTURE_BLOCKED', true, true, 'media.captureStream blocked');
            throw new DOMException('Media stream capture is blocked by ECI Security Shield.', 'SecurityError');
          },
          writable: false,
          configurable: false,
        });
      }
    } catch (_err) {
      // Ignore if non-configurable
    }

    // 4. Disable Picture-in-Picture on any video elements
    try {
      var videos = document.querySelectorAll('video');
      for (var i = 0; i < videos.length; i++) {
        videos[i].disablePictureInPicture = true;
        videos[i].setAttribute('controlsList', 'nodownload noremoteplayback');
      }
    } catch (_err) {
      // Ignore
    }
  }

  function handleShortcut(e) {
    var key = (e.key || '').toLowerCase();
    var code = e.code || '';
    var keyCode = e.keyCode || e.which || 0;
    var ctrlOrMeta = !!(e.ctrlKey || e.metaKey);

    // PrintScreen (Windows / Linux / Android hardware key)
    if (key === 'printscreen' || code === 'PrintScreen' || keyCode === 44) {
      e.preventDefault();
      e.stopPropagation();
      poisonClipboard();
      engageCurtain('PRINT_SCREEN', true, true, 'PrintScreen key');
      return;
    }

    // Windows Snipping Tool (Win+Shift+S) & macOS Screenshot/Recording (Cmd+Shift+3/4/5/6)
    if (
      e.metaKey &&
      e.shiftKey &&
      (key === 's' || key === '3' || key === '4' || key === '5' || key === '6')
    ) {
      e.preventDefault();
      e.stopPropagation();
      poisonClipboard();
      engageCurtain('CAPTURE_SHORTCUT', true, true, 'OS capture shortcut Meta+Shift+' + key.toUpperCase());
      return;
    }

    // Browser screenshot shortcut (Ctrl+Shift+S)
    if (e.ctrlKey && e.shiftKey && key === 's') {
      e.preventDefault();
      e.stopPropagation();
      poisonClipboard();
      engageCurtain('CAPTURE_SHORTCUT', true, true, 'Browser capture shortcut Ctrl+Shift+S');
      return;
    }

    // Print / Save PDF (Ctrl+P / Cmd+P)
    if (ctrlOrMeta && key === 'p') {
      e.preventDefault();
      e.stopPropagation();
      engageCurtain('PRINT_ATTEMPT', true, true, 'Print shortcut Ctrl/Cmd+P');
      return;
    }

    // Save Page (Ctrl+S / Cmd+S)
    if (ctrlOrMeta && !e.shiftKey && key === 's') {
      e.preventDefault();
      e.stopPropagation();
      showToast(texts.toasts.SAVE_PAGE);
      reportViolation('SAVE_PAGE', 'Save page shortcut');
      return;
    }

    // View Source (Ctrl+U / Cmd+U)
    if (ctrlOrMeta && key === 'u') {
      e.preventDefault();
      e.stopPropagation();
      engageCurtain('VIEW_SOURCE', true, true, 'View source shortcut');
      return;
    }

    // DevTools shortcuts (F12, Ctrl/Cmd+Shift+I/J/C, Cmd+Alt+I/J/C)
    if (
      key === 'f12' ||
      keyCode === 123 ||
      (ctrlOrMeta && e.shiftKey && (key === 'i' || key === 'j' || key === 'c')) ||
      (e.metaKey && e.altKey && (key === 'i' || key === 'j' || key === 'c'))
    ) {
      e.preventDefault();
      e.stopPropagation();
      engageCurtain('DEVTOOLS_SHORTCUT', true, true, 'DevTools shortcut ' + (e.key || keyCode));
      return;
    }

    // Copy / Cut outside editable form inputs
    if (ctrlOrMeta && (key === 'c' || key === 'x') && !isEditableTarget(e.target)) {
      e.preventDefault();
      e.stopPropagation();
      showToast(texts.toasts.COPY_ATTEMPT);
      reportViolation('COPY_ATTEMPT', 'Copy shortcut outside input');
    }
  }

  function installTamperWatcher() {
    if (typeof window.MutationObserver !== 'function' || !document.body) return;

    function checkIntegrity() {
      if (isRebuildingOverlay) return;
      var wm = document.getElementById('eci-sec-watermark');
      var curtain = document.getElementById('eci-sec-curtain');
      var wmHidden =
        wm &&
        (wm.style.display === 'none' ||
          wm.style.visibility === 'hidden' ||
          wm.style.opacity === '0' ||
          wm.hidden);

      if (!wm || !curtain || wmHidden) {
        if (wm && wmHidden) {
          wm.hidden = false;
          wm.style.removeProperty('display');
          wm.style.removeProperty('visibility');
          wm.style.removeProperty('opacity');
        }
        engageCurtain('DOM_TAMPER', true, true, 'Security overlay removal/hide attempted');
        attachNodeWatchers();
      }
    }

    var bodyObserver = new window.MutationObserver(checkIntegrity);
    bodyObserver.observe(document.body, { childList: true });

    var nodeObserver = new window.MutationObserver(checkIntegrity);
    function attachNodeWatchers() {
      nodeObserver.disconnect();
      var wm = document.getElementById('eci-sec-watermark');
      var curtain = document.getElementById('eci-sec-curtain');
      if (wm) {
        nodeObserver.observe(wm, { attributes: true, attributeFilter: ['style', 'class', 'hidden'] });
      }
      if (curtain) {
        nodeObserver.observe(curtain, { attributes: true, attributeFilter: ['style', 'class', 'hidden'] });
      }
    }
    attachNodeWatchers();
  }

  function installDevToolsSizeMonitor() {
    if (!isTopWindow) return;
    window.setInterval(function () {
      if (window.outerWidth <= 0 || window.outerHeight <= 0) return;
      var widthDelta = window.outerWidth - window.innerWidth;
      var heightDelta = window.outerHeight - window.innerHeight;
      if (widthDelta > 210 || heightDelta > 210) {
        engageCurtain('DEVTOOLS_OPEN', true, true, 'Docked DevTools viewport delta detected');
      }
    }, 1500);
  }

  function initShield() {
    ensureShieldElements();
    hardenCaptureApis();
    installTamperWatcher();
    installDevToolsSizeMonitor();

    // Refresh forensic watermark timestamp every 60s
    window.setInterval(function () {
      var wm = document.getElementById('eci-sec-watermark');
      if (!wm) return;
      var freshUrl = createWatermarkDataUrl();
      if (freshUrl) {
        wm.style.backgroundImage = 'url("' + freshUrl + '")';
      }
    }, 60000);

    // Keyboard capture interception on both keydown & keyup (some OSes only emit PrintScreen on keyup)
    window.addEventListener('keydown', handleShortcut, true);
    window.addEventListener('keyup', function (e) {
      var key = (e.key || '').toLowerCase();
      var code = e.code || '';
      var keyCode = e.keyCode || e.which || 0;
      if (key === 'printscreen' || code === 'PrintScreen' || keyCode === 44) {
        e.preventDefault();
        e.stopPropagation();
        poisonClipboard();
        engageCurtain('PRINT_SCREEN', true, true, 'PrintScreen keyup');
      }
    }, true);

    // Right-click menu block
    document.addEventListener(
      'contextmenu',
      function (e) {
        if (isEditableTarget(e.target)) return;
        e.preventDefault();
        showToast(texts.toasts.CONTEXT_MENU);
        reportViolation('CONTEXT_MENU', 'Context menu blocked');
      },
      true
    );

    // Copy & Cut block outside inputs
    document.addEventListener(
      'copy',
      function (e) {
        if (isEditableTarget(e.target)) return;
        e.preventDefault();
        showToast(texts.toasts.COPY_ATTEMPT);
        reportViolation('COPY_ATTEMPT', 'Copy event blocked');
      },
      true
    );
    document.addEventListener(
      'cut',
      function (e) {
        if (isEditableTarget(e.target)) return;
        e.preventDefault();
        showToast(texts.toasts.COPY_ATTEMPT);
      },
      true
    );

    // Drag-and-drop asset saving block
    document.addEventListener(
      'dragstart',
      function (e) {
        if (isEditableTarget(e.target)) return;
        e.preventDefault();
      },
      true
    );

    // Native print event block
    window.addEventListener('beforeprint', function () {
      engageCurtain('PRINT_ATTEMPT', true, true, 'Browser beforeprint triggered');
    });

    // Tab switch / OS app-switcher blackout curtain
    document.addEventListener('visibilitychange', function () {
      if (document.hidden) {
        engageCurtain('PRIVACY_CURTAIN', false, false);
      } else {
        releasePassiveCurtain();
      }
    });

    // Window blur blackout curtain for top-level windows (defeats Snipping Tool / OBS focus shift)
    if (isTopWindow) {
      window.addEventListener('blur', function () {
        engageCurtain('PRIVACY_CURTAIN', false, false);
      });
      window.addEventListener('focus', function () {
        releasePassiveCurtain();
      });
    }
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', initShield);
  } else {
    initShield();
  }
})();
