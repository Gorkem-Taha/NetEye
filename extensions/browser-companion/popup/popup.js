/**
 * NetEye Browser Shield — Popup Controller
 *
 * Pure ES module with instant TR / EN localization, live telemetry counters,
 * active tab site exemption toggle, shield switches, and Desktop Native Messaging sync.
 */

const api = globalThis.browser ?? globalThis.chrome;

const TRANSLATIONS = {
  en: {
    appTitle: "NetEye Browser Shield",
    appSubtitle: "Companion v0.1.0",
    nativeConnected: "Desktop Daemon: Connected",
    nativeOffline: "Desktop Daemon: Standalone",
    nativeKillSwitch: "Desktop Kill-Switch Active",
    killSwitchBadge: "KILL-SWITCH",
    syncBtn: "Sync",
    syncingBtn: "Syncing...",
    siteLabel: "Current Site",
    systemPage: "Internal / System Page",
    statusProtected: "Protected",
    statusExempt: "Exempt",
    statusSystem: "System",
    exemptSiteBtn: "Exempt This Site",
    reenableSiteBtn: "Re-enable Shield for Site",
    lblWebrtc: "WebRTC Leak Block",
    descWebrtc: "Disable non-proxied UDP candidates",
    lblFingerprint: "Fingerprint Hardening",
    descFingerprint: "Canvas, WebGL, Audio & Navigator",
    lblTracking: "Tracking Param Stripping",
    descTracking: "Strip utm_*, fbclid, gclid & 23 more",
    lblGpc: "Global Privacy Control",
    descGpc: "Send Sec-GPC: 1 & navigator signal",
    countParams: "Params Stripped",
    countFingerprints: "Fingerprints Masked",
    countWebrtc: "WebRTC Guards",
    footerPrivacy: "Local-only · Zero external telemetry",
    exemptCount: (n) => `${n} exempt`,
  },
  tr: {
    appTitle: "NetEye Tarayıcı Kalkanı",
    appSubtitle: "Eklenti v0.1.0",
    nativeConnected: "Masaüstü Servisi: Bağlı",
    nativeOffline: "Masaüstü Servisi: Bağımsız",
    nativeKillSwitch: "Masaüstü Kill-Switch Etkin",
    killSwitchBadge: "KİLİT AÇIK",
    syncBtn: "Eşitle",
    syncingBtn: "Eşitleniyor...",
    siteLabel: "Aktif Site",
    systemPage: "Dahili / Sistem Sayfası",
    statusProtected: "Korumalı",
    statusExempt: "Muaf",
    statusSystem: "Sistem",
    exemptSiteBtn: "Bu Siteyi Muaf Tut",
    reenableSiteBtn: "Site Kalkanını Yeniden Aç",
    lblWebrtc: "WebRTC Sızıntı Engelleme",
    descWebrtc: "Proksisiz UDP adaylarını devre dışı bırak",
    lblFingerprint: "Parmak İzi Sertleştirme",
    descFingerprint: "Canvas, WebGL, Ses ve Navigator",
    lblTracking: "Takip Parametresi Temizleme",
    descTracking: "utm_*, fbclid, gclid ve 23 parametre",
    lblGpc: "Global Gizlilik Kontrolü",
    descGpc: "Sec-GPC: 1 başlığı ve tarayıcı sinyali",
    countParams: "Temizlenen Param",
    countFingerprints: "Maskelenen İz",
    countWebrtc: "WebRTC Koruması",
    footerPrivacy: "Yalnızca yerel · Sıfır dış telemetri",
    exemptCount: (n) => `${n} muaf`,
  },
};

const els = {
  appTitle: document.getElementById("app-title"),
  appSubtitle: document.getElementById("app-subtitle"),
  langButtons: Array.from(document.querySelectorAll(".lang-btn")),
  nativePill: document.getElementById("native-pill"),
  nativeStatusText: document.getElementById("native-status-text"),
  nativeMetaText: document.getElementById("native-meta-text"),
  killSwitchBadge: document.getElementById("killswitch-badge"),
  syncBtn: document.getElementById("sync-btn"),
  siteLabel: document.getElementById("site-label"),
  siteHost: document.getElementById("site-host"),
  siteStatusBadge: document.getElementById("site-status-badge"),
  exemptBtn: document.getElementById("exempt-btn"),
  lblWebrtc: document.getElementById("lbl-webrtc"),
  descWebrtc: document.getElementById("desc-webrtc"),
  lblFingerprint: document.getElementById("lbl-fingerprint"),
  descFingerprint: document.getElementById("desc-fingerprint"),
  lblTracking: document.getElementById("lbl-tracking"),
  descTracking: document.getElementById("desc-tracking"),
  lblGpc: document.getElementById("lbl-gpc"),
  descGpc: document.getElementById("desc-gpc"),
  toggleWebrtc: document.getElementById("toggle-webrtc"),
  toggleFingerprint: document.getElementById("toggle-fingerprint"),
  toggleTracking: document.getElementById("toggle-tracking"),
  toggleGpc: document.getElementById("toggle-gpc"),
  countParams: document.getElementById("count-params"),
  countFingerprints: document.getElementById("count-fingerprints"),
  countWebrtc: document.getElementById("count-webrtc"),
  lblCountParams: document.getElementById("lbl-count-params"),
  lblCountFingerprints: document.getElementById("lbl-count-fingerprints"),
  lblCountWebrtc: document.getElementById("lbl-count-webrtc"),
  footerPrivacy: document.getElementById("footer-privacy"),
  exemptCountBadge: document.getElementById("exempt-count-badge"),
};

let currentState = {
  settings: {
    webrtcLeakBlock: true,
    fingerprintHardening: true,
    trackingParamStripping: true,
    gpcEnabled: true,
    language: "en",
    exemptDomains: [],
  },
  telemetry: {
    trackingParamsStripped: 0,
    fingerprintsMitigated: 0,
    webrtcLeaksBlocked: 0,
  },
  nativeStatus: {
    connected: false,
    hostName: "com.owog.neteye.companion",
    daemonVersion: null,
    killSwitchActive: false,
    lastError: null,
  },
  activeTab: {
    hostname: "",
    url: "",
    isHttp: false,
    isExempt: false,
  },
};

function sendRuntimeMessage(payload) {
  return new Promise((resolve) => {
    if (!api?.runtime?.sendMessage) {
      resolve(null);
      return;
    }
    try {
      const maybePromise = api.runtime.sendMessage(payload, (response) => {
        void api.runtime.lastError;
        resolve(response ?? null);
      });
      if (maybePromise && typeof maybePromise.then === "function") {
        maybePromise.then(resolve).catch(() => resolve(null));
      }
    } catch {
      resolve(null);
    }
  });
}

function getDict() {
  return currentState.settings.language === "tr" ? TRANSLATIONS.tr : TRANSLATIONS.en;
}

function render() {
  const t = getDict();
  const { settings, telemetry, nativeStatus, activeTab } = currentState;

  document.documentElement.lang = settings.language === "tr" ? "tr" : "en";
  els.appTitle.textContent = t.appTitle;
  els.appSubtitle.textContent = t.appSubtitle;

  for (const btn of els.langButtons) {
    btn.classList.toggle("active", btn.dataset.lang === settings.language);
  }

  // Desktop Native Messaging pill
  if (nativeStatus.killSwitchActive) {
    els.nativePill.dataset.state = "killswitch";
    els.nativeStatusText.textContent = t.nativeKillSwitch;
    els.killSwitchBadge.textContent = t.killSwitchBadge;
    els.killSwitchBadge.classList.remove("hidden");
  } else if (nativeStatus.connected) {
    els.nativePill.dataset.state = "connected";
    els.nativeStatusText.textContent = t.nativeConnected;
    els.killSwitchBadge.classList.add("hidden");
  } else {
    els.nativePill.dataset.state = "offline";
    els.nativeStatusText.textContent = t.nativeOffline;
    els.killSwitchBadge.classList.add("hidden");
  }

  els.nativeMetaText.textContent = nativeStatus.daemonVersion
    ? `${nativeStatus.hostName} · v${nativeStatus.daemonVersion}`
    : nativeStatus.hostName || "com.owog.neteye.companion";
  els.syncBtn.textContent = t.syncBtn;

  // Current tab & site exemption card
  els.siteLabel.textContent = t.siteLabel;
  if (activeTab.isHttp && activeTab.hostname) {
    els.siteHost.textContent = activeTab.hostname;
    els.exemptBtn.disabled = false;
    if (activeTab.isExempt) {
      els.siteStatusBadge.textContent = t.statusExempt;
      els.siteStatusBadge.className = "site-status exempt";
      els.exemptBtn.textContent = t.reenableSiteBtn;
      els.exemptBtn.classList.add("is-exempt");
    } else {
      els.siteStatusBadge.textContent = t.statusProtected;
      els.siteStatusBadge.className = "site-status protected";
      els.exemptBtn.textContent = t.exemptSiteBtn;
      els.exemptBtn.classList.remove("is-exempt");
    }
  } else {
    els.siteHost.textContent = t.systemPage;
    els.siteStatusBadge.textContent = t.statusSystem;
    els.siteStatusBadge.className = "site-status system";
    els.exemptBtn.textContent = t.exemptSiteBtn;
    els.exemptBtn.classList.remove("is-exempt");
    els.exemptBtn.disabled = true;
  }

  // 4 Shield toggles
  els.lblWebrtc.textContent = t.lblWebrtc;
  els.descWebrtc.textContent = t.descWebrtc;
  els.lblFingerprint.textContent = t.lblFingerprint;
  els.descFingerprint.textContent = t.descFingerprint;
  els.lblTracking.textContent = t.lblTracking;
  els.descTracking.textContent = t.descTracking;
  els.lblGpc.textContent = t.lblGpc;
  els.descGpc.textContent = t.descGpc;

  els.toggleWebrtc.checked = Boolean(settings.webrtcLeakBlock);
  els.toggleFingerprint.checked = Boolean(settings.fingerprintHardening);
  els.toggleTracking.checked = Boolean(settings.trackingParamStripping);
  els.toggleGpc.checked = Boolean(settings.gpcEnabled);

  // 3 Live counter tiles
  els.countParams.textContent = String(telemetry.trackingParamsStripped ?? 0);
  els.countFingerprints.textContent = String(telemetry.fingerprintsMitigated ?? 0);
  els.countWebrtc.textContent = String(telemetry.webrtcLeaksBlocked ?? 0);

  els.lblCountParams.textContent = t.countParams;
  els.lblCountFingerprints.textContent = t.countFingerprints;
  els.lblCountWebrtc.textContent = t.countWebrtc;

  // Footer
  els.footerPrivacy.textContent = t.footerPrivacy;
  const exemptTotal = Array.isArray(settings.exemptDomains)
    ? settings.exemptDomains.length
    : 0;
  if (exemptTotal > 0) {
    els.exemptCountBadge.textContent = t.exemptCount(exemptTotal);
    els.exemptCountBadge.classList.remove("hidden");
  } else {
    els.exemptCountBadge.classList.add("hidden");
  }
}

function applyResponseState(response) {
  if (!response || response.ok === false) {
    return;
  }
  if (response.settings) {
    currentState.settings = response.settings;
  }
  if (response.telemetry) {
    currentState.telemetry = response.telemetry;
  }
  if (response.nativeStatus) {
    currentState.nativeStatus = response.nativeStatus;
  }
  if (response.activeTab) {
    currentState.activeTab = response.activeTab;
  }
  render();
}

async function updateSetting(patch) {
  currentState.settings = { ...currentState.settings, ...patch };
  render();
  const response = await sendRuntimeMessage({
    type: "UPDATE_SETTINGS",
    settings: patch,
  });
  applyResponseState(response);
}

// Event bindings
for (const btn of els.langButtons) {
  btn.addEventListener("click", () => {
    const nextLang = btn.dataset.lang === "tr" ? "tr" : "en";
    if (nextLang !== currentState.settings.language) {
      void updateSetting({ language: nextLang });
    }
  });
}

els.toggleWebrtc.addEventListener("change", () => {
  void updateSetting({ webrtcLeakBlock: els.toggleWebrtc.checked });
});

els.toggleFingerprint.addEventListener("change", () => {
  void updateSetting({ fingerprintHardening: els.toggleFingerprint.checked });
});

els.toggleTracking.addEventListener("change", () => {
  void updateSetting({ trackingParamStripping: els.toggleTracking.checked });
});

els.toggleGpc.addEventListener("change", () => {
  void updateSetting({ gpcEnabled: els.toggleGpc.checked });
});

els.exemptBtn.addEventListener("click", async () => {
  const domain = currentState.activeTab?.hostname;
  if (!domain) {
    return;
  }
  const response = await sendRuntimeMessage({
    type: "TOGGLE_EXEMPT_DOMAIN",
    domain,
  });
  applyResponseState(response);
});

els.syncBtn.addEventListener("click", async () => {
  const t = getDict();
  els.syncBtn.disabled = true;
  els.syncBtn.textContent = t.syncingBtn;
  const response = await sendRuntimeMessage({ type: "SYNC_NATIVE" });
  els.syncBtn.disabled = false;
  applyResponseState(response);
  if (!response) {
    render();
  }
});

// Live refresh when counters update while popup is open
if (api?.storage?.onChanged) {
  api.storage.onChanged.addListener((changes, areaName) => {
    if (areaName !== "local") {
      return;
    }
    if (changes.telemetry?.newValue) {
      currentState.telemetry = changes.telemetry.newValue;
    }
    if (changes.nativeStatus?.newValue) {
      currentState.nativeStatus = changes.nativeStatus.newValue;
    }
    render();
  });
}

async function init() {
  render();
  const response = await sendRuntimeMessage({ type: "GET_STATE" });
  applyResponseState(response);
}

void init();
