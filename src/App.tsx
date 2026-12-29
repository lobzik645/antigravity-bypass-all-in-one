import { useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { getCurrentWindow } from "@tauri-apps/api/window";
import {
  AntigravityLogo,
  BrandLogo,
  CodexLogo,
  IconArrowRight,
  IconBell,
  IconCheck,
  IconChevronRight,
  IconCopy,
  IconDownload,
  IconFolder,
  IconGauge,
  IconGlobe,
  IconHome,
  IconPlay,
  IconPlus,
  IconPower,
  IconRadar,
  IconRefresh,
  IconShield,
  IconSliders,
  IconSnowflake,
  IconSparkles,
  IconSpinner,
  IconStar,
  IconTelegram,
  IconTerminal,
  IconTrash,
  IconTray,
  IconWinClose,
  IconWinMinimize,
  IconWrench,
  IconX,
  IconZap,
} from "./components/Icons";
import "./App.css";
import {
  detectBrowserLang,
  localizeBackendText,
  resolveLang,
  STRINGS,
  type Lang,
  type LangSetting,
} from "./i18n";

type Page = "overview" | "antigravity" | "webai" | "dns" | "patches" | "settings" | "logs";
type AppMode = "antigravity" | "codex";
type EditionKey = "ag2" | "ide" | "cli" | "codex_desktop" | "codex_cli" | "codex_ide";

interface AppConfig {
  smart_dns_enabled: boolean;
  ag_transport: "warp" | "smart_dns";
  language: LangSetting;
  custom_proxy_url: string | null;
  custom_proxy_urls: string[];
  web_ai_enabled: boolean;
  best_doh_url: string | null;
  best_doh_bootstrap_ip: string | null;
  cached_sni_proxy_ips?: string[];
  custom_doh_urls: string[];
  auto_start_windows: boolean;
  auto_patch_and_launch: boolean;
  minimize_to_tray: boolean;
  auto_mtu: boolean;
  vpn_mtu: number;
  auto_heal: boolean;
  freeze_on_network_change: boolean;
  notifications_enabled: boolean;
  wsl_compat: boolean;
  ag2_path: string | null;
  ide_path: string | null;
  cli_path: string | null;
  launch_ag2: boolean;
  launch_ide: boolean;
  launch_cli: boolean;
  codex_desktop_path: string | null;
  codex_cli_path: string | null;
  codex_ide_path: string | null;
  launch_codex_desktop: boolean;
  launch_codex_cli: boolean;
  launch_codex_ide: boolean;
}

interface HealthReport {
  dnscache_ok: boolean;
  port53_ok: boolean;
  ide_found: boolean;
  network_ok: boolean;
  gpo_nrpt_warning: boolean;
  zapret_warning?: boolean;
  stale_env_proxy?: string | null;
  summary: string;
  issues: string[];
}

interface RegionCheckReport {
  antigravity_ok: boolean;
  antigravity_detail: string;
  gemini_ok: boolean;
  gemini_detail: string;
  codex_ok: boolean;
  codex_detail: string;
  country: string | null;
  ip: string | null;
}

interface DnsProbeItem {
  url: string;
  host: string;
  ok: boolean;
  latency_ms: number | null;
  ip: string | null;
  reason: string;
  proxy_country?: string | null;
}

interface WebAiProbeItem {
  id: string;
  name: string;
  host: string;
  url: string;
  ok: boolean;
  latency_ms: number | null;
  detail: string;
}

interface LogDiagnostic {
  kind: string;
  title: string;
  subtitle: string;
  at: string;
}

interface CustomProxyProbeItem {
  url: string;
  label: string;
  ok: boolean;
  latency_ms: number | null;
  reason: string;
}

const WEB_AI_SERVICES: { id: string; name: string; host: string; url: string; note: string }[] = [
  { id: "chatgpt", name: "ChatGPT", host: "chatgpt.com", url: "https://chatgpt.com/", note: "OpenAI · Sora" },
  { id: "claude", name: "Claude", host: "claude.ai", url: "https://claude.ai/", note: "Anthropic" },
  { id: "gemini", name: "Gemini", host: "gemini.google.com", url: "https://gemini.google.com/app", note: "Google AI" },
  { id: "aistudio", name: "Google AI Studio", host: "aistudio.google.com", url: "https://aistudio.google.com/", note: "Gemini API" },
  { id: "notebooklm", name: "NotebookLM", host: "notebook.google.com", url: "https://notebook.google.com/", note: "Google Labs" },
  { id: "stitch", name: "Google Stitch", host: "stitch.google.com", url: "https://stitch.google.com/", note: "UI Design" },
  { id: "grok", name: "Grok", host: "grok.com", url: "https://grok.com/", note: "xAI" },
  { id: "copilot", name: "Copilot", host: "copilot.microsoft.com", url: "https://copilot.microsoft.com/", note: "Microsoft" },
];

interface UpdateInfo {
  version: string;
  tag: string;
  html_url: string;
  download_url: string | null;
  asset_name: string | null;
  is_installer: boolean;
}

interface UiState {
  app_version: string;
  detected_language?: Lang;
  effective_language?: Lang;
  update_available: UpdateInfo | null;
  updating_app: boolean;
  running_task: boolean;
  task_label: string;
  ag_running: boolean;
  ls_running: boolean;
  last_response_at: string | null;
  last_response_ms: number | null;
  patch_status: string;
  network_mode: string;
  web_proxy_mode: string | null;
  ag_proxy_port: number | null;
  active_dns: string | null;
  last_dns_error: string | null;
  last_auto_heal: string | null;
  retry_prompt: string | null;
  log_diagnostic: LogDiagnostic | null;
  detected_ag2_path: string | null;
  detected_ide_path: string | null;
  detected_cli_path: string | null;
  ag2_path_valid: boolean;
  ide_path_valid: boolean;
  cli_path_valid: boolean;
  codex_running: boolean;
  codex_last_response_at: string | null;
  codex_last_response_ms: number | null;
  codex_proxy_port: number | null;
  detected_codex_desktop_path: string | null;
  detected_codex_cli_path: string | null;
  detected_codex_ide_path: string | null;
  codex_desktop_path_valid: boolean;
  codex_cli_path_valid: boolean;
  codex_ide_path_valid: boolean;
  health: HealthReport;
  dns_results: DnsProbeItem[];
  logs: string[];
  config: AppConfig;
}

const isTauriEnv = () => typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;

const NAV_DEFS: { id: Page; key: "navOverview" | "navWebAi" | "navDns" | "navPatches" | "navSettings" | "navLogs" | null; Icon: typeof IconHome }[] = [
  { id: "overview", key: "navOverview", Icon: IconHome },
  { id: "antigravity", key: null, Icon: AntigravityLogo },
  { id: "webai", key: "navWebAi", Icon: IconSparkles },
  { id: "dns", key: "navDns", Icon: IconGlobe },
  { id: "patches", key: "navPatches", Icon: IconShield },
  { id: "settings", key: "navSettings", Icon: IconSliders },
  { id: "logs", key: "navLogs", Icon: IconTerminal },
];

const emptyConfig: AppConfig = {
  smart_dns_enabled: true,
  ag_transport: "warp",
  language: "auto",
  custom_proxy_url: null,
  custom_proxy_urls: [],
  web_ai_enabled: true,
  best_doh_url: null,
  best_doh_bootstrap_ip: null,
  custom_doh_urls: [],
  auto_start_windows: false,
  auto_patch_and_launch: false,
  minimize_to_tray: true,
  auto_mtu: true,
  vpn_mtu: 1380,
  auto_heal: true,
  freeze_on_network_change: true,
  notifications_enabled: true,
  wsl_compat: false,
  ag2_path: null,
  ide_path: null,
  cli_path: null,
  launch_ag2: false,
  launch_ide: false,
  launch_cli: false,
  codex_desktop_path: null,
  codex_cli_path: null,
  codex_ide_path: null,
  launch_codex_desktop: false,
  launch_codex_cli: false,
  launch_codex_ide: false,
};

const emptyHealth: HealthReport = {
  dnscache_ok: true,
  port53_ok: true,
  ide_found: true,
  network_ok: true,
  gpo_nrpt_warning: false,
  summary: "Проверка...",
  issues: [],
};

function extractHost(url: string): string {
  return url.replace(/^https?:\/\//, "").split(/[/?#]/)[0] || url;
}

function formatProxyLabel(raw: string): string {
  return raw.replace(/^([a-z][a-z0-9+.-]*:\/\/)[^@\s/]+@/i, "$1***@");
}

function parseLog(raw: string) {
  const m = raw.match(/^\[(\d{2}:\d{2}:\d{2})\]\s*(.*)$/);
  const time = m ? m[1] : null;
  const text = m ? m[2] : raw;
  const low = text.toLowerCase();
  let tone: "" | "ok" | "warn" | "err" = "";
  if (
    low.includes("ошиб") ||
    low.includes("утечка") ||
    low.includes("недоступ") ||
    low.includes("не найден") ||
    low.includes("заблокирован") ||
    low.includes("error") ||
    low.includes("failed") ||
    low.includes("leak") ||
    low.includes("blocked")
  ) {
    tone = "err";
  } else if (
    low.includes("auto-heal") ||
    low.includes("внимание") ||
    low.includes("нужен vpn") ||
    low.includes("предупрежд") ||
    low.includes("сохраняется") ||
    low.includes("warn")
  ) {
    tone = "warn";
  } else if (
    low.includes("пропатчен") ||
    low.includes("запущен") ||
    low.includes("выбран") ||
    low.includes("ответил") ||
    low.includes("применён") ||
    low.includes("восстановлен") ||
    low.includes("готово") ||
    low.includes("patched") ||
    low.includes("active") ||
    low.includes("ready")
  ) {
    tone = "ok";
  }
  return { time, text, tone };
}

function Toggle({ checked, onChange }: { checked: boolean; onChange: (next: boolean) => void }) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      className={`toggle ${checked ? "on" : ""}`}
      onClick={(e) => {
        e.stopPropagation();
        onChange(!checked);
      }}
    >
      <span className="toggleThumb" />
    </button>
  );
}

function App() {
  const [page, setPage] = useState<Page>("overview");
  const [mode, setMode] = useState<AppMode>(() => {
    try {
      return localStorage.getItem("lunapatcher_mode") === "codex" ? "codex" : "antigravity";
    } catch {
      return "antigravity";
    }
  });
  const switchMode = (next: AppMode) => {
    setMode(next);
    try {
      localStorage.setItem("lunapatcher_mode", next);
    } catch {
      // ignore storage errors
    }
  };
  const [sidebarExpanded, setSidebarExpanded] = useState<boolean>(() => {
    try {
      return localStorage.getItem("lunapatcher_sidebar_expanded") === "1";
    } catch {
      return false;
    }
  });
  const toggleSidebar = () => {
    setSidebarExpanded((prev) => {
      const next = !prev;
      try {
        localStorage.setItem("lunapatcher_sidebar_expanded", next ? "1" : "0");
      } catch {
        // ignore storage errors
      }
      return next;
    });
  };
  const initialBrowserLang = detectBrowserLang();
  const [state, setState] = useState<UiState>({
    app_version: "6.4.2",
    detected_language: initialBrowserLang,
    effective_language: initialBrowserLang,
    update_available: null,
    updating_app: false,
    running_task: false,
    task_label: "Ожидание",
    ag_running: false,
    ls_running: false,
    last_response_at: null,
    last_response_ms: null,
    patch_status: "Не проверено",
    network_mode: "Ожидание",
    web_proxy_mode: null,
    ag_proxy_port: null,
    active_dns: null,
    last_dns_error: null,
    last_auto_heal: null,
    retry_prompt: null,
    log_diagnostic: null,
    detected_ag2_path: null,
    detected_ide_path: null,
    detected_cli_path: null,
    ag2_path_valid: false,
    ide_path_valid: false,
    cli_path_valid: false,
    codex_running: false,
    codex_last_response_at: null,
    codex_last_response_ms: null,
    codex_proxy_port: null,
    detected_codex_desktop_path: null,
    detected_codex_cli_path: null,
    detected_codex_ide_path: null,
    codex_desktop_path_valid: false,
    codex_cli_path_valid: false,
    codex_ide_path_valid: false,
    health: emptyHealth,
    dns_results: [],
    logs: [STRINGS[initialBrowserLang].connectingCore],
    config: emptyConfig,
  });

  const detectedLang: Lang = state.detected_language ?? initialBrowserLang;
  const lang: Lang = resolveLang(state.config.language, detectedLang);
  const t = STRINGS[lang];
  const bt = (s: string | null | undefined) => localizeBackendText(s, lang);

  useEffect(() => {
    document.documentElement.lang = lang;
  }, [lang]);

  const [dnsInput, setDnsInput] = useState("");
  const [proxyDraft, setProxyDraft] = useState("");
  const [proxyError, setProxyError] = useState<string | null>(null);
  const [pathDrafts, setPathDrafts] = useState<Record<EditionKey, string>>({
    ag2: "",
    ide: "",
    cli: "",
    codex_desktop: "",
    codex_cli: "",
    codex_ide: "",
  });
  const [dnsError, setDnsError] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [probingDns, setProbingDns] = useState(false);
  const [probingWebAi, setProbingWebAi] = useState(false);
  const [webAiResults, setWebAiResults] = useState<Record<string, WebAiProbeItem>>({});
  const [updatingNow, setUpdatingNow] = useState(false);
  const [checkingUpdate, setCheckingUpdate] = useState(false);
  const [repairingDns, setRepairingDns] = useState(false);
  const [rotatingNode, setRotatingNode] = useState(false);
  const [checkingRegion, setCheckingRegion] = useState(false);
  const [regionCheck, setRegionCheck] = useState<RegionCheckReport | null>(null);
  const [probingProxies, setProbingProxies] = useState(false);
  const [proxyProbeResults, setProxyProbeResults] = useState<Record<string, CustomProxyProbeItem>>({});
  const [patchingNow, setPatchingNow] = useState(false);
  const [launchPending, setLaunchPending] = useState(false);
  const [savedFlash, setSavedFlash] = useState(false);
  const [copied, setCopied] = useState(false);
  const [reportCopied, setReportCopied] = useState(false);

  const configRef = useRef<AppConfig>(emptyConfig);
  const configQueueRef = useRef<Promise<void>>(Promise.resolve());
  const pendingSavesRef = useRef<number>(0);
  const focusedPathRef = useRef<EditionKey | null>(null);
  const lastSyncedPathsRef = useRef<Record<EditionKey, string>>({
    ag2: "",
    ide: "",
    cli: "",
    codex_desktop: "",
    codex_cli: "",
    codex_ide: "",
  });
  const webAiProbeGenRef = useRef<number>(0);
  const webAiProbingRef = useRef<boolean>(false);
  const prevWebAiEnabledRef = useRef<boolean>(emptyConfig.web_ai_enabled);

  const errorTimerRef = useRef<number | null>(null);
  const savedTimerRef = useRef<number | null>(null);
  const copiedTimerRef = useRef<number | null>(null);
  const reportTimerRef = useRef<number | null>(null);

  const syncState = (next: UiState, forceConfig = false) => {
    const keepOptimisticConfig = !forceConfig && pendingSavesRef.current > 0;
    const effectiveConfig = keepOptimisticConfig ? configRef.current : next.config;
    if (!keepOptimisticConfig) {
      configRef.current = next.config;
    }

    if (next.running_task) {
      setLaunchPending(false);
    }

    setState({ ...next, config: effectiveConfig });

    // Only sync path drafts when the field isn't actively focused AND backend value actually changed.
    const nextPaths: Record<EditionKey, string> = {
      ag2: effectiveConfig.ag2_path ?? "",
      ide: effectiveConfig.ide_path ?? "",
      cli: effectiveConfig.cli_path ?? "",
      codex_desktop: effectiveConfig.codex_desktop_path ?? "",
      codex_cli: effectiveConfig.codex_cli_path ?? "",
      codex_ide: effectiveConfig.codex_ide_path ?? "",
    };
    setPathDrafts((prev) => {
      let changed = false;
      const out = { ...prev };
      (["ag2", "ide", "cli", "codex_desktop", "codex_cli", "codex_ide"] as EditionKey[]).forEach((k) => {
        if (focusedPathRef.current !== k && nextPaths[k] !== lastSyncedPathsRef.current[k]) {
          out[k] = nextPaths[k];
          lastSyncedPathsRef.current[k] = nextPaths[k];
          changed = true;
        }
      });
      return changed ? out : prev;
    });
  };

  const showError = (err: unknown) => {
    setActionError(String(err));
    if (errorTimerRef.current) window.clearTimeout(errorTimerRef.current);
    errorTimerRef.current = window.setTimeout(() => setActionError(null), 4500);
  };

  const flashSaved = () => {
    setSavedFlash(true);
    if (savedTimerRef.current) window.clearTimeout(savedTimerRef.current);
    savedTimerRef.current = window.setTimeout(() => setSavedFlash(false), 1300);
  };

  useEffect(() => {
    if (!isTauriEnv()) return;
    let cancelled = false;
    let gotLiveUpdate = false;

    invoke<UiState>("get_state")
      .then((s) => {
        if (cancelled || gotLiveUpdate) return;
        if (pendingSavesRef.current === 0) {
          lastSyncedPathsRef.current = {
            ag2: s.config.ag2_path ?? "",
            ide: s.config.ide_path ?? "",
            cli: s.config.cli_path ?? "",
            codex_desktop: s.config.codex_desktop_path ?? "",
            codex_cli: s.config.codex_cli_path ?? "",
            codex_ide: s.config.codex_ide_path ?? "",
          };
          setPathDrafts({ ...lastSyncedPathsRef.current });
          syncState(s, true);
        } else {
          syncState(s, false);
        }
      })
      .catch((e) => {
        if (!cancelled) showError(e);
      });

    const unlistenPromise = listen<UiState>("state-update", (e) => {
      if (cancelled) return;
      gotLiveUpdate = true;
      syncState(e.payload);
    });
    return () => {
      cancelled = true;
      unlistenPromise.then((u) => u());
      if (errorTimerRef.current) window.clearTimeout(errorTimerRef.current);
      if (savedTimerRef.current) window.clearTimeout(savedTimerRef.current);
      if (copiedTimerRef.current) window.clearTimeout(copiedTimerRef.current);
      if (reportTimerRef.current) window.clearTimeout(reportTimerRef.current);
    };
  }, []);

  useEffect(() => {
    const enabledChanged = prevWebAiEnabledRef.current !== state.config.web_ai_enabled;
    prevWebAiEnabledRef.current = state.config.web_ai_enabled;
    // Do not discard an in-flight `check_web_ai_now` when it updates `web_proxy_mode` during start/auto-heal.
    if (webAiProbingRef.current && !enabledChanged) return;
    webAiProbeGenRef.current += 1;
    setWebAiResults({});
  }, [state.config.web_ai_enabled, state.web_proxy_mode, state.network_mode]);

  const minimizeWindow = () => {
    if (isTauriEnv()) getCurrentWindow().minimize().catch(() => {});
  };

  const closeWindow = () => {
    if (isTauriEnv()) getCurrentWindow().close().catch(() => {});
  };

  const openTelegram = async () => {
    if (!isTauriEnv()) {
      window.open("https://t.me/LunaPatcherAG", "_blank", "noopener");
      return;
    }
    try {
      await invoke("open_telegram");
    } catch (e) {
      showError(e);
    }
  };

  const hasLaunchTarget =
    state.config.launch_ag2 || state.config.launch_ide || state.config.launch_cli;
  const hasCodexLaunchTarget =
    state.config.launch_codex_desktop || state.config.launch_codex_cli || state.config.launch_codex_ide;

  const launch = async () => {
    if (state.running_task || launchPending || !hasLaunchTarget || !isTauriEnv()) return;
    setLaunchPending(true);
    try {
      await invoke("launch_antigravity");
    } catch (e) {
      showError(e);
    } finally {
      setLaunchPending(false);
    }
  };

  const launchCodex = async () => {
    if (state.running_task || launchPending || !hasCodexLaunchTarget || !isTauriEnv()) return;
    setLaunchPending(true);
    try {
      await invoke("launch_codex");
    } catch (e) {
      showError(e);
    } finally {
      setLaunchPending(false);
    }
  };

  const installUpdate = async () => {
    if (updatingNow || state.updating_app || !state.update_available || !isTauriEnv()) return;
    setUpdatingNow(true);
    try {
      await invoke("install_app_update");
    } catch (e) {
      showError(e);
    } finally {
      setUpdatingNow(false);
    }
  };

  const checkUpdatesManual = async () => {
    if (checkingUpdate || !isTauriEnv()) return;
    setCheckingUpdate(true);
    try {
      const next = await invoke<UiState>("check_app_update");
      syncState(next);
    } catch (e) {
      showError(e);
    } finally {
      setCheckingUpdate(false);
    }
  };

  /** Serializes backend config mutations and keeps `configRef` authoritative so queued `patchConfig` never clobbers proxies/DNS. */
  const enqueueConfigCommand = (
    run: () => Promise<UiState>,
    opts?: { onSuccess?: (next: UiState) => void; onError?: (err: unknown) => void }
  ) => {
    pendingSavesRef.current += 1;
    configQueueRef.current = configQueueRef.current.then(async () => {
      try {
        const next = await run();
        pendingSavesRef.current = Math.max(0, pendingSavesRef.current - 1);
        syncState(next, true);
        opts?.onSuccess?.(next);
      } catch (e) {
        pendingSavesRef.current = Math.max(0, pendingSavesRef.current - 1);
        if (opts?.onError) {
          opts.onError(e);
        } else {
          showError(e);
        }
      }
    });
  };

  const patchConfig = (patchOrFn: Partial<AppConfig> | ((cur: AppConfig) => Partial<AppConfig>)) => {
    pendingSavesRef.current += 1;
    configQueueRef.current = configQueueRef.current.then(async () => {
      const patch = typeof patchOrFn === "function" ? patchOrFn(configRef.current) : patchOrFn;
      const updated: AppConfig = { ...configRef.current, ...patch };
      configRef.current = updated;
      setState((prev) => ({ ...prev, config: updated }));

      if (!isTauriEnv()) {
        pendingSavesRef.current = Math.max(0, pendingSavesRef.current - 1);
        flashSaved();
        return;
      }

      try {
        const next = await invoke<UiState>("update_config", { newCfg: updated });
        pendingSavesRef.current = Math.max(0, pendingSavesRef.current - 1);
        syncState(next, true);
        flashSaved();
      } catch (e) {
        pendingSavesRef.current = Math.max(0, pendingSavesRef.current - 1);
        showError(e);
        try {
          const actual = await invoke<UiState>("get_state");
          syncState(actual, true);
        } catch {
          // ignore
        }
      }
    });
  };

  const applyPatches = async () => {
    if (patchingNow || state.running_task || !hasLaunchTarget || !isTauriEnv()) return;
    setPatchingNow(true);
    try {
      const next = await invoke<UiState>("apply_patches_now");
      syncState(next);
    } catch (e) {
      showError(e);
    } finally {
      setPatchingNow(false);
    }
  };

  const benchmarkDns = async () => {
    if (probingDns || repairingDns || rotatingNode || state.running_task || !isTauriEnv()) return;
    setProbingDns(true);
    try {
      const next = await invoke<UiState>("benchmark_dns_now");
      syncState(next);
    } catch (e) {
      showError(e);
    } finally {
      setProbingDns(false);
    }
  };

  const repairDns = async () => {
    if (repairingDns || probingDns || rotatingNode || state.running_task || !isTauriEnv()) return;
    setRepairingDns(true);
    try {
      const next = await invoke<UiState>("repair_dns_now");
      syncState(next);
    } catch (e) {
      showError(e);
    } finally {
      setRepairingDns(false);
    }
  };

  const rotateNode = async () => {
    if (rotatingNode || repairingDns || probingDns || state.running_task || !isTauriEnv()) return;
    setRotatingNode(true);
    try {
      const next = await invoke<UiState>("rotate_node_now");
      syncState(next);
    } catch (e) {
      showError(e);
    } finally {
      setRotatingNode(false);
    }
  };

  const pathKeyToConfigField: Record<EditionKey, keyof AppConfig> = {
    ag2: "ag2_path",
    ide: "ide_path",
    cli: "cli_path",
    codex_desktop: "codex_desktop_path",
    codex_cli: "codex_cli_path",
    codex_ide: "codex_ide_path",
  };

  const pickPath = async (target: EditionKey) => {
    if (!isTauriEnv()) return;
    try {
      const picked = await invoke<string | null>("pick_ag_path", { target });
      if (picked) {
        lastSyncedPathsRef.current[target] = picked;
        setPathDrafts((prev) => ({ ...prev, [target]: picked }));
        patchConfig({ [pathKeyToConfigField[target]]: picked } as Partial<AppConfig>);
      }
    } catch (e) {
      showError(e);
    }
  };

  const commitPathDraft = (target: EditionKey) => {
    const raw = pathDrafts[target].trim();
    const nextVal = raw.length > 0 ? raw : null;
    const field = pathKeyToConfigField[target];
    const prevVal = configRef.current[field] as string | null;
    lastSyncedPathsRef.current[target] = nextVal ?? "";
    if (nextVal !== prevVal) {
      patchConfig({ [field]: nextVal } as Partial<AppConfig>);
    }
  };

  const clearPathDraft = (target: EditionKey) => {
    lastSyncedPathsRef.current[target] = "";
    setPathDrafts((prev) => ({ ...prev, [target]: "" }));
    patchConfig({ [pathKeyToConfigField[target]]: null } as Partial<AppConfig>);
  };

  const addCustomProxy = async (rawOverride?: string) => {
    setProxyError(null);
    const trimmed = (rawOverride ?? proxyDraft).trim();
    if (!trimmed) return;
    const isBulk = /[\r\n,;\s]/.test(trimmed);
    if (!isBulk && !/^(socks5h?|http):\/\/.+:\d+$/i.test(trimmed)) {
      setProxyError(t.customProxyFormatErr);
      return;
    }
    if (!isTauriEnv()) return;
    enqueueConfigCommand(() => invoke<UiState>("add_custom_proxies", { raw: trimmed }), {
      onSuccess: () => {
        // Only clear draft if user hasn't started typing a new proxy while the IPC was in flight.
        setProxyDraft((cur) => (cur.trim() === trimmed ? "" : cur));
      },
      onError: (e) => setProxyError(String(e)),
    });
  };

  const probeCustomProxies = async () => {
    if (probingProxies || !isTauriEnv()) return;
    setProbingProxies(true);
    try {
      const list = await invoke<CustomProxyProbeItem[]>("probe_custom_proxies_now");
      const map: Record<string, CustomProxyProbeItem> = {};
      for (const item of list) {
        map[item.url] = item;
      }
      setProxyProbeResults(map);
      // Sync reordered proxy list through configQueueRef so concurrent patchConfig doesn't clobber it.
      enqueueConfigCommand(() => invoke<UiState>("get_state"));
    } catch (e) {
      showError(e);
    } finally {
      setProbingProxies(false);
    }
  };

  const dismissLogDiagnostic = async () => {
    const prevDiag = state.log_diagnostic;
    setState((prev) => ({ ...prev, log_diagnostic: null }));
    if (!isTauriEnv()) return;
    try {
      const next = await invoke<UiState>("dismiss_log_diagnostic");
      syncState(next);
    } catch (e) {
      setState((prev) => ({ ...prev, log_diagnostic: prevDiag }));
      showError(e);
    }
  };

  const removeCustomProxy = async (url: string) => {
    if (!isTauriEnv()) return;
    enqueueConfigCommand(() => invoke<UiState>("remove_custom_proxy", { url }));
  };

  const selectCustomProxy = async (url: string) => {
    if (!isTauriEnv()) return;
    enqueueConfigCommand(() => invoke<UiState>("select_custom_proxy", { url }));
  };

  const checkGoogleRegion = async () => {
    if (checkingRegion || !isTauriEnv()) return;
    setCheckingRegion(true);
    try {
      const rep = await invoke<RegionCheckReport>("check_google_region_now");
      setRegionCheck(rep);
    } catch (e) {
      showError(e);
    } finally {
      setCheckingRegion(false);
    }
  };

  const addDns = async () => {
    setDnsError(null);
    const trimmed = dnsInput.trim();
    if (!trimmed) return;
    if (!isTauriEnv()) {
      if (!trimmed.startsWith("https://")) {
        setDnsError(t.urlMustStartHttps);
        return;
      }
      setState((prev) => {
        const nextCfg = {
          ...prev.config,
          custom_doh_urls: prev.config.custom_doh_urls.includes(trimmed)
            ? prev.config.custom_doh_urls
            : [...prev.config.custom_doh_urls, trimmed],
        };
        configRef.current = nextCfg;
        return { ...prev, config: nextCfg };
      });
      setDnsInput("");
      return;
    }
    enqueueConfigCommand(() => invoke<UiState>("add_custom_dns", { url: trimmed }), {
      onSuccess: () => {
        setDnsInput((cur) => (cur.trim() === trimmed ? "" : cur));
      },
      onError: (e) => setDnsError(String(e)),
    });
  };

  const removeDns = async (url: string) => {
    if (!isTauriEnv()) return;
    enqueueConfigCommand(() => invoke<UiState>("remove_custom_dns", { url }));
  };

  const selectDns = async (url: string) => {
    if (!isTauriEnv()) return;
    enqueueConfigCommand(() => invoke<UiState>("select_best_dns", { url }));
  };

  const clearLogs = async () => {
    if (!isTauriEnv()) {
      setState((prev) => ({ ...prev, logs: [] }));
      return;
    }
    try {
      const next = await invoke<UiState>("clear_logs");
      syncState(next);
    } catch (e) {
      showError(e);
    }
  };

  const copyLogs = async () => {
    try {
      await navigator.clipboard.writeText(state.logs.join("\n"));
      setCopied(true);
      if (copiedTimerRef.current) window.clearTimeout(copiedTimerRef.current);
      copiedTimerRef.current = window.setTimeout(() => setCopied(false), 1300);
    } catch (e) {
      showError(e);
    }
  };

  const copyReport = async () => {
    try {
      const redactCreds = (s: string) => s.replace(/([a-z][a-z0-9+.-]*:\/\/)[^@\s/]+@/gi, "$1***@");
      const proxyFleet = state.config.custom_proxy_urls?.length
        ? state.config.custom_proxy_urls.map(redactCreds).join(", ")
        : state.config.custom_proxy_url
        ? redactCreds(state.config.custom_proxy_url)
        : "none";
      const okDnsCount = state.dns_results.filter((d) => d.ok).length;
      const lines = [
        `LunaPatcher v${state.app_version} Diagnostics`,
        `Language: ${state.config.language} (effective=${state.effective_language}, os=${state.detected_language})`,
        `Transport: ${state.config.ag_transport} | SmartDNS=${state.config.smart_dns_enabled} | WebAI=${state.config.web_ai_enabled} | WSL=${state.config.wsl_compat}`,
        `Network: ${state.network_mode}`,
        `WebProxy: ${state.web_proxy_mode ?? "off"} | ActiveDNS: ${state.active_dns ?? "none"} | CustomProxy: ${proxyFleet}`,
        `DNS pool: ${okDnsCount}/${state.dns_results.length} ok | LastDnsError: ${state.last_dns_error ?? "none"} | LogDiag: ${state.log_diagnostic?.kind ?? "none"}`,
        `Antigravity: running=${state.ag_running}, LS=${state.ls_running}, patches=${state.patch_status}, lastResp=${state.last_response_ms ?? "-"}ms`,
        `Codex: running=${state.codex_running}, lastResp=${state.codex_last_response_ms ?? "-"}ms`,
        `Health: ${state.health.summary} (dnscache=${state.health.dnscache_ok}, port53=${state.health.port53_ok}, gpo_nrpt=${state.health.gpo_nrpt_warning}, zapret=${Boolean(state.health.zapret_warning)}, stale_env=${state.health.stale_env_proxy ?? "none"})`,
        ...(state.health.issues.length > 0 ? [`Issues: ${state.health.issues.join(" | ")}`] : []),
        // Backend stores logs newest-first (insert(0, ...)), so slice(0, 35) captures the 35 newest entries.
        `--- Last ${Math.min(35, state.logs.length)} logs ---`,
        ...state.logs.slice(0, 35).map(redactCreds),
      ];
      await navigator.clipboard.writeText(lines.join("\n"));
      setReportCopied(true);
      if (reportTimerRef.current) window.clearTimeout(reportTimerRef.current);
      reportTimerRef.current = window.setTimeout(() => setReportCopied(false), 1600);
    } catch (e) {
      showError(e);
    }
  };

  const testFreeze = async () => {
    if (!isTauriEnv()) return;
    try {
      await invoke("test_freeze_overlay");
    } catch (e) {
      showError(e);
    }
  };

  const checkWebAi = async () => {
    if (probingWebAi || !isTauriEnv()) return;
    const gen = ++webAiProbeGenRef.current;
    webAiProbingRef.current = true;
    setProbingWebAi(true);
    try {
      const list = await invoke<WebAiProbeItem[]>("check_web_ai_now");
      if (webAiProbeGenRef.current !== gen) return;
      const next: Record<string, WebAiProbeItem> = {};
      for (const item of list) {
        next[item.id] = item;
      }
      setWebAiResults(next);
    } catch (e) {
      if (webAiProbeGenRef.current === gen) showError(e);
    } finally {
      webAiProbingRef.current = false;
      setProbingWebAi(false);
    }
  };

  const openExternal = async (url: string) => {
    if (!isTauriEnv()) {
      window.open(url, "_blank", "noopener");
      return;
    }
    try {
      await invoke("open_external_url", { url });
    } catch (e) {
      showError(e);
    }
  };

  const navItems = NAV_DEFS.map((item) => ({
    id: item.id,
    label: item.key ? t[item.key] : "Antigravity",
    Icon: item.Icon,
  }));
  const activeNavIdx = navItems.findIndex((i) => i.id === page);
  const busyNow = state.running_task || launchPending;

  const hasNetError =
    state.network_mode.includes("УТЕЧКА") ||
    state.network_mode.includes("LEAK") ||
    state.network_mode.includes("Ошибка") ||
    state.network_mode.includes("Error") ||
    state.network_mode.includes("Нужен VPN") ||
    state.network_mode.includes("недоступны") ||
    state.network_mode.includes("заблокированы");

  const vpnActive = state.network_mode.startsWith("VPN");
  const vpnClean = vpnActive && !hasNetError;

  const patchTone =
    state.patch_status === "Применены" || state.patch_status === "Applied"
      ? "ok"
      : state.patch_status === "Ошибка" ||
        state.patch_status === "Не найден" ||
        state.patch_status === "Error" ||
        state.patch_status === "Not found"
      ? "err"
      : state.patch_status === "Не проверено" || state.patch_status === "Not checked"
      ? "muted"
      : "warn";

  const overallTone = busyNow
    ? "warn"
    : !hasLaunchTarget
    ? "warn"
    : hasNetError
    ? "err"
    : state.ag_running
    ? "ok"
    : "muted";

  const overallText = busyNow
    ? bt(state.task_label)
    : !hasLaunchTarget
    ? t.noAgSelected
    : hasNetError
    ? bt(state.network_mode)
    : state.ag_running
    ? t.okRunning
    : t.notRunning;

  const isCodex = mode === "codex";

  const selectedNames: string[] = [];
  if (state.config.launch_ag2) selectedNames.push("2.0");
  if (state.config.launch_ide) selectedNames.push("IDE");
  if (state.config.launch_cli) selectedNames.push("CLI");
  const launchTargetLabel = selectedNames.length > 0 ? selectedNames.join(" + ") : t.notSelected;

  const selectedCodexNames: string[] = [];
  if (state.config.launch_codex_desktop) selectedCodexNames.push("Desktop");
  if (state.config.launch_codex_cli) selectedCodexNames.push("CLI");
  if (state.config.launch_codex_ide) selectedCodexNames.push("IDE");
  const codexTargetLabel =
    selectedCodexNames.length > 0 ? selectedCodexNames.join(" + ") : t.notSelected;

  const codexNetReady = vpnClean || Boolean(state.codex_proxy_port) || Boolean(state.web_proxy_mode);
  const codexTone = busyNow
    ? "warn"
    : !hasCodexLaunchTarget
    ? "warn"
    : vpnActive && hasNetError
    ? "err"
    : state.codex_running
    ? "ok"
    : "muted";

  const codexOverallText = busyNow
    ? bt(state.task_label)
    : !hasCodexLaunchTarget
    ? t.noCodexSelected
    : vpnActive && hasNetError
    ? `${t.vpnLeak} (RU/BY)`
    : state.codex_running
    ? t.okRunning
    : t.notRunning;

  const codexResponseText = state.codex_last_response_at
    ? `${state.codex_last_response_at} (${state.codex_last_response_ms ?? 0} ${t.msUnit})`
    : codexNetReady
    ? t.readyToCheck
    : t.noResponse;

  const sideDotTone = isCodex ? codexTone : overallTone;
  const sideActiveNow = isCodex ? state.codex_running : state.ag_running;

  const aiResponseText = state.last_response_at
    ? `${state.last_response_at} (${state.last_response_ms ?? 0} ${t.msUnit})`
    : state.ag_running
    ? t.waitingResponse
    : t.noResponse;

  const editions: {
    key: EditionKey;
    title: string;
    tag: string;
    checked: boolean;
    valid: boolean;
    detected: string | null;
    custom: string | null;
    placeholder: string;
    toggle: () => void;
  }[] = [
    {
      key: "ag2",
      title: "Antigravity 2.0",
      tag: "Desktop App",
      checked: state.config.launch_ag2,
      valid: state.ag2_path_valid,
      detected: state.detected_ag2_path,
      custom: state.config.ag2_path,
      placeholder: state.detected_ag2_path ?? t.autoFind("Antigravity.exe"),
      toggle: () => patchConfig((c) => ({ launch_ag2: !c.launch_ag2 })),
    },
    {
      key: "ide",
      title: "Antigravity IDE",
      tag: "VS Code IDE",
      checked: state.config.launch_ide,
      valid: state.ide_path_valid,
      detected: state.detected_ide_path,
      custom: state.config.ide_path,
      placeholder: state.detected_ide_path ?? t.autoFind("Antigravity IDE.exe"),
      toggle: () => patchConfig((c) => ({ launch_ide: !c.launch_ide })),
    },
    {
      key: "cli",
      title: "Antigravity CLI",
      tag: "agy",
      checked: state.config.launch_cli,
      valid: state.cli_path_valid,
      detected: state.detected_cli_path,
      custom: state.config.cli_path,
      placeholder: state.detected_cli_path ?? t.autoFind("agy.exe"),
      toggle: () => patchConfig((c) => ({ launch_cli: !c.launch_cli })),
    },
  ];

  const codexEditions: typeof editions = [
    {
      key: "codex_desktop",
      title: "Codex Desktop",
      tag: "OpenAI App",
      checked: state.config.launch_codex_desktop,
      valid: state.codex_desktop_path_valid,
      detected: state.detected_codex_desktop_path,
      custom: state.config.codex_desktop_path,
      placeholder: state.detected_codex_desktop_path ?? t.autoFind("Codex.exe"),
      toggle: () => patchConfig((c) => ({ launch_codex_desktop: !c.launch_codex_desktop })),
    },
    {
      key: "codex_cli",
      title: "Codex CLI",
      tag: "codex",
      checked: state.config.launch_codex_cli,
      valid: state.codex_cli_path_valid,
      detected: state.detected_codex_cli_path,
      custom: state.config.codex_cli_path,
      placeholder: state.detected_codex_cli_path ?? t.autoFind("codex.exe / codex.cmd"),
      toggle: () => patchConfig((c) => ({ launch_codex_cli: !c.launch_codex_cli })),
    },
    {
      key: "codex_ide",
      title: "Codex IDE",
      tag: "VS Code / Cursor",
      checked: state.config.launch_codex_ide,
      valid: state.codex_ide_path_valid,
      detected: state.detected_codex_ide_path,
      custom: state.config.codex_ide_path,
      placeholder: state.detected_codex_ide_path ?? t.autoFind("Code.exe / Cursor.exe"),
      toggle: () => patchConfig((c) => ({ launch_codex_ide: !c.launch_codex_ide })),
    },
  ];

  const renderEditionCard = (ed: (typeof editions)[number]) => {
    const draft = pathDrafts[ed.key];
    const showClear = draft.trim().length > 0 || Boolean(ed.custom);
    return (
      <div className={`editionCard ${ed.checked ? "selected" : ""}`} key={ed.key}>
        <div className="editionTop" onClick={ed.toggle}>
          <div className="editionMeta">
            <span className="editionTitle">{ed.title}</span>
            <span className="editionTag">{ed.tag}</span>
          </div>
          <div className="editionRight">
            <span
              className={`pathBadge ${ed.valid ? "ok" : ed.checked ? "err" : "muted"}`}
              title={ed.detected ?? t.notAutoFoundTip}
            >
              {ed.valid ? t.found : t.notFound}
            </span>
            <Toggle checked={ed.checked} onChange={ed.toggle} />
          </div>
        </div>
        <div className="pathRow">
          <input
            className="input pathInput"
            placeholder={ed.placeholder}
            value={draft}
            onFocus={() => {
              focusedPathRef.current = ed.key;
            }}
            onChange={(e) => {
              const val = e.target.value;
              setPathDrafts((prev) => ({ ...prev, [ed.key]: val }));
            }}
            onBlur={() => {
              focusedPathRef.current = null;
              commitPathDraft(ed.key);
            }}
            onKeyDown={(e) => {
              if (e.key === "Enter") {
                (e.target as HTMLInputElement).blur();
              }
            }}
          />
          <button
            type="button"
            className="btnSecondary pathPickBtn"
            onMouseDown={(e) => e.preventDefault()}
            onClick={() => pickPath(ed.key)}
            title={t.browseFileTip(ed.title)}
          >
            <IconFolder size={12} />
            <span>{t.browse}</span>
          </button>
          {showClear && (
            <button
              type="button"
              className="iconBtn danger"
              onMouseDown={(e) => e.preventDefault()}
              onClick={() => clearPathDraft(ed.key)}
              title={t.resetToAutoTip}
            >
              <IconX size={12} />
            </button>
          )}
        </div>
      </div>
    );
  };

  return (
    <div className={`shell ${isCodex ? "mode-codex" : ""}`}>
      {/* Slim Pure-Black Titlebar */}
      <header className="titlebar">
        <div
          className="titleDrag"
          data-tauri-drag-region
          onMouseDown={(e) => {
            if (e.button === 0 && e.detail === 1 && isTauriEnv()) {
              e.preventDefault();
              getCurrentWindow().startDragging().catch(() => {});
            }
          }}
        >
          <span className="titleBrand">
            <BrandLogo size={14} />
            <span>LunaPatcher</span>
          </span>
        </div>
        <div className="winControls">
          <button type="button" className="winBtn" onClick={minimizeWindow} aria-label={t.minimize} title={t.minimize}>
            <IconWinMinimize />
          </button>
          <button
            type="button"
            className="winBtn close"
            onClick={closeWindow}
            aria-label={t.close}
            title={state.config.minimize_to_tray ? t.minimizeToTrayTip : t.close}
          >
            <IconWinClose />
          </button>
        </div>
      </header>

      <div className="body">
        {/* Compact Icon-Only Left Sidebar (expands via hover rail button) */}
        <aside className={`sidebar ${sidebarExpanded ? "expanded" : ""}`}>
          <div className="sideToggleZone">
            <button
              type="button"
              className="sideToggleBtn"
              onClick={toggleSidebar}
              aria-label={sidebarExpanded ? t.collapseSidebar : t.expandSidebar}
              title={sidebarExpanded ? t.collapseSidebar : t.expandSidebar}
            >
              <IconChevronRight size={12} />
            </button>
          </div>

          <nav className="navList">
            <div className="navIndicator" style={{ transform: `translateY(${Math.max(0, activeNavIdx) * 34}px)` }} />
            {navItems.map(({ id, label, Icon }) => {
              const active = page === id;
              const isClientTab = id === "antigravity";
              const clientNeedsTarget = isCodex ? !hasCodexLaunchTarget : !hasLaunchTarget;
              const tooltipLabel = isClientTab ? (isCodex ? "Codex" : "Antigravity") : label;
              return (
                <button
                  key={id}
                  type="button"
                  className={`navItem ${active ? "active" : ""}`}
                  onClick={() => setPage(id)}
                  title={!sidebarExpanded ? tooltipLabel : undefined}
                >
                  {isClientTab ? (
                    <span className={`navSwap ${isCodex ? "is-codex" : ""}`}>
                      <span className="navSwapItem ag">
                        <AntigravityLogo size={14} />
                        <span className="navLabel">Antigravity</span>
                      </span>
                      <span className="navSwapItem codex">
                        <CodexLogo size={14} />
                        <span className="navLabel">Codex</span>
                      </span>
                    </span>
                  ) : (
                    <>
                      <Icon size={14} />
                      <span className="navLabel">{label}</span>
                    </>
                  )}
                  {isClientTab && clientNeedsTarget && (
                    <span
                      className="dot warn"
                      title={isCodex ? t.chooseCodexTip : t.chooseAgTip}
                    />
                  )}
                  {id === "webai" &&
                    state.config.web_ai_enabled &&
                    (vpnClean || Boolean(state.web_proxy_mode)) && (
                      <span className="dot ok" title={bt(state.web_proxy_mode) || t.webAiActiveTip} />
                    )}
                  {id === "webai" && state.config.web_ai_enabled && vpnActive && hasNetError && (
                    <span className="dot err" title={bt(state.network_mode)} />
                  )}
                  {id === "dns" && hasNetError && <span className="dot err" title={bt(state.last_dns_error ?? state.network_mode)} />}
                  {id === "logs" && state.logs.length > 0 && <span className="navCount">{state.logs.length}</span>}
                </button>
              );
            })}
          </nav>

          <div className="sideFoot">
            <button
              type="button"
              className="tgLink"
              onClick={openTelegram}
              title={t.telegramTitle}
            >
              <IconTelegram size={12} />
              <span>@LunaPatcherAG</span>
            </button>
            <span
              className="sideState"
              title={!sidebarExpanded ? (busyNow ? t.sideLaunching : sideActiveNow ? t.sideActive : t.sideIdle) : undefined}
            >
              <span className={`dot ${sideDotTone} ${busyNow || sideActiveNow ? "pulse" : ""}`} />
              <span>{busyNow ? t.sideLaunching : sideActiveNow ? t.sideActive : t.sideIdle}</span>
            </span>
          </div>
        </aside>

        {/* Main Content Area — strict zero page scroll */}
        <main className="main">
          {actionError && (
            <div className="errToast" title={bt(actionError)} onClick={() => setActionError(null)}>
              <span>{bt(actionError)}</span>
              <IconX size={11} />
            </div>
          )}

          {page === "overview" && (
            <div className="view" key="overview">
              <div className="modeSwitchWrap">
                <div className={`modeSwitch ${isCodex ? "codex" : ""}`} role="tablist" aria-label={t.selectModeAria}>
                  <span className="modeSwitchThumb" aria-hidden="true" />
                  <button
                    type="button"
                    role="tab"
                    aria-selected={!isCodex}
                    className={`modeSwitchBtn ${!isCodex ? "active" : ""}`}
                    onClick={() => switchMode("antigravity")}
                  >
                    <AntigravityLogo size={12} />
                    <span>Antigravity</span>
                  </button>
                  <button
                    type="button"
                    role="tab"
                    aria-selected={isCodex}
                    className={`modeSwitchBtn ${isCodex ? "active" : ""}`}
                    onClick={() => switchMode("codex")}
                  >
                    <CodexLogo size={12} />
                    <span>Codex</span>
                  </button>
                </div>
              </div>

              <div className="modePager">
                <div className={`modeTrack ${isCodex ? "codex" : ""}`}>
                  {/* Page 1: Antigravity */}
                  <div className={`modePane ${!isCodex ? "active" : ""}`} aria-hidden={isCodex}>
                    <div className="launchBlock">
                      <div className="launchHead">
                        <div className="statusLine">
                          <span className={`dot ${overallTone} ${busyNow || state.ag_running ? "pulse" : ""}`} />
                          <span>
                            {busyNow
                              ? bt(state.task_label)
                              : !hasLaunchTarget
                              ? t.chooseAgFirst
                              : state.ag_running
                              ? t.agRunningTitle
                              : t.readyWith(launchTargetLabel)}
                          </span>
                        </div>
                        <div className="heroTitle">Antigravity</div>
                      </div>

                      <div
                        className={`launchActions ${
                          Boolean(state.update_available) || !hasLaunchTarget || hasNetError ? "multi" : ""
                        }`}
                      >
                        <button
                          type="button"
                          className={`btnPrimary ${!hasLaunchTarget ? "locked" : ""}`}
                          onClick={launch}
                          disabled={busyNow || !hasLaunchTarget}
                          title={!hasLaunchTarget ? t.chooseAgBtnTip : undefined}
                        >
                          {busyNow ? (
                            <>
                              <IconSpinner size={13} className="spin" />
                              <span>{t.running}</span>
                            </>
                          ) : (
                            <>
                              <IconPlay size={12} />
                              <span>{state.ag_running ? t.restart : t.launch}</span>
                            </>
                          )}
                        </button>

                        {state.update_available && (
                          <button
                            type="button"
                            className="btnUpdate"
                            onClick={installUpdate}
                            disabled={updatingNow || state.updating_app}
                            title={t.updateTip(state.update_available.tag)}
                          >
                            {updatingNow || state.updating_app ? (
                              <>
                                <IconSpinner size={12} className="spin" />
                                <span>{t.updating}</span>
                              </>
                            ) : (
                              <>
                                <IconDownload size={12} />
                                <span>{t.updateTo(state.update_available.version)}</span>
                              </>
                            )}
                          </button>
                        )}

                        {!hasLaunchTarget ? (
                          <button
                            type="button"
                            className="btnJump"
                            onClick={() => setPage("antigravity")}
                          >
                            <span>{t.chooseAgBtn}</span>
                            <IconArrowRight size={12} />
                          </button>
                        ) : (
                          hasNetError && (
                            <button
                              type="button"
                              className="btnSecondary"
                              style={{ height: 34 }}
                              onClick={repairDns}
                              disabled={repairingDns || busyNow}
                              title={t.repairDnsTip}
                            >
                              <IconWrench size={12} className={repairingDns ? "spin" : ""} />
                              <span>{repairingDns ? t.repairing : t.repairDns}</span>
                            </button>
                          )
                        )}
                      </div>
                    </div>

                    <div className="divider" />

                    <div className="sectionLabel">{t.sectionStatus}</div>
                    <div className="kvTable">
                      <div className="kvRow">
                        <span className="kvKey">{t.status}</span>
                        <span className={`kvVal ${overallTone}`} title={overallText}>{overallText}</span>
                      </div>
                      <div className="kvRow">
                        <span className="kvKey">{t.lastAiResponse}</span>
                        <span className={`kvVal ${state.last_response_at ? "ok" : "muted"}`}>{aiResponseText}</span>
                      </div>
                      <div className="kvRow">
                        <span className="kvKey">{t.languageServer}</span>
                        <span className={`kvVal ${state.ls_running ? "ok" : "muted"}`}>
                          {state.ls_running ? t.active : t.stopped}
                        </span>
                      </div>
                      <div className="kvRow">
                        <span className="kvKey">{t.patches}</span>
                        <span className={`kvVal ${patchTone}`}>{bt(state.patch_status)}</span>
                      </div>
                      <div className="kvRow">
                        <span className="kvKey">{t.networkDns}</span>
                        <span
                          className={`kvVal ${hasNetError ? "err" : state.ag_proxy_port ? "ok" : ""}`}
                          title={bt(state.last_dns_error ?? state.network_mode)}
                        >
                          {bt(state.network_mode)}
                        </span>
                      </div>
                      {state.config.web_ai_enabled && (
                        <div className="kvRow">
                          <span className="kvKey">{t.webAi}</span>
                          <span
                            className={`kvVal ${
                              vpnActive && hasNetError
                                ? "err"
                                : vpnClean || state.web_proxy_mode
                                ? "ok"
                                : "muted"
                            }`}
                            title={t.webAiSummaryTip}
                          >
                            {vpnActive && hasNetError
                              ? t.vpnLeak
                              : vpnClean
                              ? t.viaVpn
                              : bt(state.web_proxy_mode) || t.starting}
                          </span>
                        </div>
                      )}
                      <div className="kvRow">
                        <span className="kvKey">{t.system}</span>
                        <span
                          className={`kvVal ${
                            state.health.issues.length === 0
                              ? "ok"
                              : !state.health.dnscache_ok ||
                                !state.health.port53_ok ||
                                state.health.gpo_nrpt_warning ||
                                Boolean(state.health.stale_env_proxy)
                              ? "err"
                              : "warn"
                          }`}
                          title={state.health.issues.map((x) => bt(x)).join(" · ") || t.systemOkTip}
                        >
                          {bt(state.health.summary)}
                        </span>
                      </div>
                    </div>

                    {state.last_dns_error && hasNetError ? (
                      <button
                        type="button"
                        className="dnsErrLink"
                        onClick={() => setPage("dns")}
                        title={bt(state.last_dns_error)}
                      >
                        <IconGlobe size={12} />
                        <span>{bt(state.last_dns_error)}</span>
                      </button>
                    ) : state.health.stale_env_proxy ? (
                      <button
                        type="button"
                        className="dnsErrLink"
                        onClick={() => {
                          setPage("dns");
                          repairDns();
                        }}
                        title={bt(state.health.summary)}
                      >
                        <IconWrench size={12} />
                        <span>{bt(state.health.summary)}</span>
                      </button>
                    ) : state.log_diagnostic ? (
                      <div
                        className="diagBanner"
                        title={`${state.log_diagnostic.title} — ${state.log_diagnostic.subtitle} (${state.log_diagnostic.at})`}
                      >
                        <div className="diagBannerBody">
                          <span className="diagBannerTitle">
                            {state.log_diagnostic.title} · {state.log_diagnostic.at}
                          </span>
                          <span className="diagBannerSub">{state.log_diagnostic.subtitle}</span>
                        </div>
                        <button
                          type="button"
                          className="iconBtn"
                          onClick={dismissLogDiagnostic}
                          title={t.dismissTip}
                        >
                          <IconX size={11} />
                        </button>
                      </div>
                    ) : state.retry_prompt ? (
                      <div className="retryHint" title={bt(state.retry_prompt)}>
                        <IconSparkles size={12} />
                        <span>{bt(state.retry_prompt)}</span>
                      </div>
                    ) : (
                      state.last_auto_heal && (
                        <div className="healNote" title={bt(state.last_auto_heal)}>
                          <IconSparkles size={12} />
                          <span>{bt(state.last_auto_heal)}</span>
                        </div>
                      )
                    )}
                  </div>

                  {/* Page 2: Codex */}
                  <div className={`modePane ${isCodex ? "active" : ""}`} aria-hidden={!isCodex}>
                    <div className="launchBlock">
                      <div className="launchHead">
                        <div className="statusLine">
                          <span className={`dot ${codexTone} ${busyNow || state.codex_running ? "pulse" : ""}`} />
                          <span>
                            {busyNow
                              ? bt(state.task_label)
                              : !hasCodexLaunchTarget
                              ? t.chooseCodexFirst
                              : state.codex_running
                              ? t.codexRunningTitle
                              : t.readyWith(codexTargetLabel)}
                          </span>
                        </div>
                        <div className="heroTitle">Codex</div>
                      </div>

                      <div
                        className={`launchActions ${
                          Boolean(state.update_available) || !hasCodexLaunchTarget ? "multi" : ""
                        }`}
                      >
                        <button
                          type="button"
                          className={`btnPrimary ${!hasCodexLaunchTarget ? "locked" : ""}`}
                          onClick={launchCodex}
                          disabled={busyNow || !hasCodexLaunchTarget}
                          title={!hasCodexLaunchTarget ? t.chooseCodexBtnTip : undefined}
                        >
                          {busyNow ? (
                            <>
                              <IconSpinner size={13} className="spin" />
                              <span>{t.running}</span>
                            </>
                          ) : (
                            <>
                              <IconPlay size={12} />
                              <span>{state.codex_running ? t.restart : t.launch}</span>
                            </>
                          )}
                        </button>

                        {state.update_available && (
                          <button
                            type="button"
                            className="btnUpdate"
                            onClick={installUpdate}
                            disabled={updatingNow || state.updating_app}
                            title={t.updateTipShort(state.update_available.tag)}
                          >
                            {updatingNow || state.updating_app ? (
                              <>
                                <IconSpinner size={12} className="spin" />
                                <span>{t.updating}</span>
                              </>
                            ) : (
                              <>
                                <IconDownload size={12} />
                                <span>{t.updateTo(state.update_available.version)}</span>
                              </>
                            )}
                          </button>
                        )}

                        {!hasCodexLaunchTarget && (
                          <button
                            type="button"
                            className="btnJump"
                            onClick={() => setPage("antigravity")}
                          >
                            <span>{t.chooseCodexBtn}</span>
                            <IconArrowRight size={12} />
                          </button>
                        )}
                      </div>
                    </div>

                    <div className="divider" />

                    <div className="sectionLabel">{t.sectionStatus}</div>
                    <div className="kvTable">
                      <div className="kvRow">
                        <span className="kvKey">{t.status}</span>
                        <span className={`kvVal ${codexTone}`} title={codexOverallText}>{codexOverallText}</span>
                      </div>
                      <div className="kvRow">
                        <span className="kvKey">{t.openaiApiResponse}</span>
                        <span className={`kvVal ${state.codex_last_response_at ? "ok" : "muted"}`}>{codexResponseText}</span>
                      </div>
                      <div className="kvRow">
                        <span className="kvKey">{t.transport}</span>
                        <span className={`kvVal ${vpnActive && hasNetError ? "err" : codexNetReady ? "ok" : "muted"}`}>
                          {vpnActive && hasNetError
                            ? t.vpnLeak
                            : vpnClean
                            ? t.viaVpn
                            : bt(state.web_proxy_mode) || t.startOnLaunch}
                        </span>
                      </div>
                      <div className="kvRow">
                        <span className="kvKey">{t.codexProxy}</span>
                        <span className={`kvVal ${state.codex_proxy_port || vpnClean ? "ok" : "muted"}`}>
                          {vpnClean
                            ? t.directVpn
                            : state.codex_proxy_port
                            ? `127.0.0.1:${state.codex_proxy_port} ${t.selectiveTag}`
                            : t.waiting}
                        </span>
                      </div>
                      <div className="kvRow">
                        <span className="kvKey">{t.clients}</span>
                        <span className={`kvVal ${hasCodexLaunchTarget ? "" : "warn"}`}>{codexTargetLabel}</span>
                      </div>
                      <div className="kvRow">
                        <span className="kvKey">{t.binaryPatch}</span>
                        <span className="kvVal ok">{t.notRequired}</span>
                      </div>
                    </div>

                    {vpnActive && hasNetError && (
                      <div className="healNote" title={bt(state.network_mode)}>
                        <IconSparkles size={12} />
                        <span>{t.vpnLeakBanner}</span>
                      </div>
                    )}
                  </div>
                </div>
              </div>
            </div>
          )}

          {page === "antigravity" && (
            <div className="view" key="antigravity">
              <div className="modePager">
                <div className={`modeTrack ${isCodex ? "codex" : ""}`}>
                  {/* Page 1: Antigravity editions */}
                  <div className={`modePane ${!isCodex ? "active" : ""}`} aria-hidden={isCodex}>
                    <div className="viewHeader">
                      <span className="viewTitle">Antigravity</span>
                      <span className={`viewMeta ${savedFlash ? "ok" : hasLaunchTarget ? "ok" : "warn"}`}>
                        {savedFlash ? t.saved : launchTargetLabel}
                      </span>
                    </div>

                    <div className="scrollArea editionScroll">
                      <div className="editionList">{editions.map(renderEditionCard)}</div>
                    </div>

                    <div className="agFooter">
                      {!hasLaunchTarget ? (
                        <span className="agHint warn">{t.enableAgHint}</span>
                      ) : (
                        <>
                          <span className="agHint ok">{t.launchAfterPatch(launchTargetLabel)}</span>
                          <button
                            type="button"
                            className="btnSecondary"
                            style={{ height: 24, padding: "0 9px", fontSize: 10.5 }}
                            onClick={() => setPage("overview")}
                          >
                            <span>{t.toLaunch}</span>
                            <IconArrowRight size={11} />
                          </button>
                        </>
                      )}
                    </div>
                  </div>

                  {/* Page 2: Codex clients */}
                  <div className={`modePane ${isCodex ? "active" : ""}`} aria-hidden={!isCodex}>
                    <div className="viewHeader">
                      <span className="viewTitle">Codex</span>
                      <span className={`viewMeta ${savedFlash ? "ok" : hasCodexLaunchTarget ? "ok" : "warn"}`}>
                        {savedFlash ? t.saved : codexTargetLabel}
                      </span>
                    </div>

                    <div className="scrollArea editionScroll">
                      <div className="editionList">{codexEditions.map(renderEditionCard)}</div>
                    </div>

                    <div className="agFooter">
                      {!hasCodexLaunchTarget ? (
                        <span className="agHint warn">{t.enableCodexHint}</span>
                      ) : (
                        <>
                          <span className="agHint ok">{t.launchViaBypass(codexTargetLabel)}</span>
                          <button
                            type="button"
                            className="btnSecondary"
                            style={{ height: 24, padding: "0 9px", fontSize: 10.5 }}
                            onClick={() => setPage("overview")}
                          >
                            <span>{t.toLaunch}</span>
                            <IconArrowRight size={11} />
                          </button>
                        </>
                      )}
                    </div>
                  </div>
                </div>
              </div>
            </div>
          )}

          {page === "webai" && (
            <div className="view" key="webai">
              <div className="viewHeader">
                <span className="viewTitle">{t.webAi}</span>
                <div style={{ display: "inline-flex", alignItems: "center", gap: 8 }}>
                  {state.web_proxy_mode && !vpnActive && (
                    <span className="viewMeta ok" title={t.activeWebAiTransportTip}>
                      {bt(state.web_proxy_mode)}
                    </span>
                  )}
                  <button
                    type="button"
                    className="btnSecondary"
                    style={{ height: 24, padding: "0 9px", fontSize: 11 }}
                    onClick={checkWebAi}
                    disabled={probingWebAi}
                    title={t.checkWebAiTip}
                  >
                    <IconRadar size={12} className={probingWebAi ? "spin" : ""} />
                    <span>{probingWebAi ? t.testing : t.checkNow}</span>
                  </button>
                  <Toggle
                    checked={state.config.web_ai_enabled}
                    onChange={(v) => patchConfig({ web_ai_enabled: v })}
                  />
                </div>
              </div>

              {state.config.web_ai_enabled && vpnActive && hasNetError && (
                <div className="webAiNotice">
                  <span>{t.vpnLeakBanner}</span>
                </div>
              )}

              <div className="scrollArea webAiScroll">
                <div className="webAiList">
                  {WEB_AI_SERVICES.map((svc) => {
                    const probe = webAiResults[svc.id];
                    const routeReady =
                      vpnClean || (state.config.web_ai_enabled && Boolean(state.web_proxy_mode));
                    const dotTone = probe
                      ? probe.ok
                        ? "ok"
                        : "err"
                      : vpnActive && hasNetError
                      ? "err"
                      : routeReady
                      ? "ok"
                      : "";
                    return (
                      <div
                        key={svc.id}
                        className={`webAiRow ${state.config.web_ai_enabled ? "enabled" : ""}`}
                        onClick={() => openExternal(svc.url)}
                        title={`${t.openInBrowser(svc.url)}${probe ? ` · ${bt(probe.detail)}` : ""}`}
                      >
                        <div className="webAiRowLeft">
                          <span className={`dot ${dotTone}`} />
                          <span className="webAiName">{svc.name}</span>
                          <span className="webAiHost">{svc.host}</span>
                        </div>
                        <div className="webAiRowRight">
                          {probe ? (
                            probe.ok && probe.latency_ms !== null ? (
                              <span className="webAiStat ok">{probe.latency_ms} {t.msUnit}</span>
                            ) : (
                              <span className="webAiStat err" title={bt(probe.detail)}>
                                {bt(probe.detail)}
                              </span>
                            )
                          ) : (
                            <span className={`webAiStat ${vpnActive && hasNetError ? "err" : routeReady ? "ok" : "muted"}`}>
                              {vpnActive && hasNetError
                                ? t.vpnLeak
                                : vpnClean
                                ? "VPN"
                                : !state.config.web_ai_enabled
                                ? t.off
                                : routeReady
                                ? svc.note
                                : t.waiting}
                            </span>
                          )}
                          <IconArrowRight size={11} className="webAiArrow" />
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>

              <div className="agFooter">
                <span className="webAiHint" title={t.webAiFooterTip}>
                  {t.webAiFooterHint}
                </span>
              </div>
            </div>
          )}

          {page === "dns" && (
            <div className="view" key="dns">
              <div className="viewHeader">
                <span className="viewTitle">{t.networkDns}</span>
                <div style={{ display: "inline-flex", alignItems: "center", gap: 8 }}>
                  <button
                    type="button"
                    className="btnSecondary"
                    style={{ height: 24, padding: "0 8px", fontSize: 10.5 }}
                    onClick={checkGoogleRegion}
                    disabled={checkingRegion}
                    title={t.regionBtnTip}
                  >
                    <IconGlobe size={11} className={checkingRegion ? "spin" : ""} />
                    <span>{checkingRegion ? t.checkingRegion : t.regionBtn}</span>
                  </button>
                  <div
                    className={`modeSwitch transportSwitch ${state.config.ag_transport === "smart_dns" ? "right" : ""}`}
                    role="tablist"
                    aria-label={t.agTransportAria}
                  >
                    <span className="modeSwitchThumb" aria-hidden="true" />
                    <button
                      type="button"
                      role="tab"
                      aria-selected={state.config.ag_transport === "warp"}
                      className={`modeSwitchBtn ${state.config.ag_transport === "warp" ? "active" : ""}`}
                      onClick={() => patchConfig({ ag_transport: "warp" })}
                      title={t.warpTip}
                    >
                      <span>WARP</span>
                    </button>
                    <button
                      type="button"
                      role="tab"
                      aria-selected={state.config.ag_transport === "smart_dns"}
                      className={`modeSwitchBtn ${state.config.ag_transport === "smart_dns" ? "active" : ""}`}
                      onClick={() => patchConfig({ ag_transport: "smart_dns", smart_dns_enabled: true })}
                      title={t.smartDnsTip}
                    >
                      <span>Smart DNS</span>
                    </button>
                  </div>
                  <Toggle
                    checked={state.config.smart_dns_enabled}
                    onChange={(v) => patchConfig({ smart_dns_enabled: v })}
                  />
                </div>
              </div>

              <div className="dnsControls">
                <div className="dnsBest">
                  <span className="dnsBestLabel">
                    {state.config.ag_transport === "warp" ? t.warpBestLabel : t.smartDnsBestLabel}
                  </span>
                  <span
                    className="dnsBestHost"
                    title={
                      state.config.ag_transport === "warp"
                        ? bt(state.network_mode)
                        : state.config.best_doh_url ?? undefined
                    }
                  >
                    {state.config.ag_transport === "warp"
                      ? bt(state.network_mode)
                      : state.config.best_doh_url
                      ? extractHost(state.config.best_doh_url)
                      : t.autoPickOnLaunch}
                  </span>
                </div>
                <div className="dnsBtnGroup">
                  <button
                    type="button"
                    className="btnSecondary"
                    style={{ height: 28, padding: "0 9px", fontSize: 11 }}
                    onClick={rotateNode}
                    disabled={rotatingNode || repairingDns || probingDns || busyNow}
                    title={t.rotateNodeTip}
                  >
                    <IconRefresh size={12} className={rotatingNode ? "spin" : ""} />
                    <span>{rotatingNode ? t.rotatingNode : t.rotateNodeShort}</span>
                  </button>
                  <button
                    type="button"
                    className="btnSecondary"
                    style={{ height: 28, padding: "0 9px", fontSize: 11 }}
                    onClick={repairDns}
                    disabled={repairingDns || probingDns || rotatingNode || busyNow}
                    title={t.repairBtnTip}
                  >
                    <IconWrench size={12} className={repairingDns ? "spin" : ""} />
                    <span>{repairingDns ? t.repairing : t.repairShort}</span>
                  </button>
                  <button
                    type="button"
                    className="btnSecondary"
                    style={{ height: 28, padding: "0 9px", fontSize: 11 }}
                    onClick={benchmarkDns}
                    disabled={probingDns || repairingDns || rotatingNode || busyNow}
                  >
                    <IconRadar size={12} className={probingDns ? "spin" : ""} />
                    <span>{probingDns ? t.testing : t.checkNow}</span>
                  </button>
                </div>
              </div>

              {regionCheck && (
                <div className="regionBar">
                  <div className="regionChips">
                    <span className={`regionChip ${regionCheck.antigravity_ok ? "ok" : "err"}`} title={regionCheck.antigravity_detail}>
                      <span className={`dot ${regionCheck.antigravity_ok ? "ok" : "err"}`} />
                      <span>Google AI: {regionCheck.antigravity_detail}</span>
                    </span>
                    <span className={`regionChip ${regionCheck.gemini_ok ? "ok" : "err"}`} title={regionCheck.gemini_detail}>
                      <span className={`dot ${regionCheck.gemini_ok ? "ok" : "err"}`} />
                      <span>Gemini: {regionCheck.gemini_detail}</span>
                    </span>
                    <span className={`regionChip ${regionCheck.codex_ok ? "ok" : "err"}`} title={regionCheck.codex_detail}>
                      <span className={`dot ${regionCheck.codex_ok ? "ok" : "err"}`} />
                      <span>Codex: {regionCheck.codex_detail}</span>
                    </span>
                    {regionCheck.country && (
                      <span className="regionChip" title={regionCheck.ip ?? undefined}>
                        <span>IP: {regionCheck.country}</span>
                      </span>
                    )}
                  </div>
                  <button type="button" className="iconBtn" onClick={() => setRegionCheck(null)}>
                    <IconX size={11} />
                  </button>
                </div>
              )}

              {state.last_dns_error && (
                <div className="dnsDiagBanner" title={bt(state.last_dns_error)}>
                  {bt(state.last_dns_error)}
                </div>
              )}

              {state.config.ag_transport === "warp" ? (
                <>
                  <div className="addRow">
                    <input
                      className="input"
                      placeholder={t.customProxyPlaceholder}
                      value={proxyDraft}
                      onChange={(e) => {
                        setProxyDraft(e.target.value);
                        if (proxyError) setProxyError(null);
                      }}
                      onPaste={(e) => {
                        const text = e.clipboardData?.getData("text") ?? "";
                        if (/[\r\n,;]/.test(text.trim())) {
                          e.preventDefault();
                          addCustomProxy(text);
                        }
                      }}
                      onKeyDown={(e) => {
                        if (e.key === "Enter") addCustomProxy();
                      }}
                    />
                    <button
                      type="button"
                      className="btnSecondary"
                      onClick={() => addCustomProxy()}
                      style={{ width: 32, padding: 0 }}
                      title={t.addProxyTip}
                    >
                      <IconPlus size={14} />
                    </button>
                  </div>
                  {proxyError && <div className="errLine">{bt(proxyError)}</div>}
                </>
              ) : (
                <>
                  <div className="addRow">
                    <input
                      className="input"
                      placeholder="https://dns.dagami.ru/dns-query"
                      value={dnsInput}
                      onChange={(e) => {
                        setDnsInput(e.target.value);
                        if (dnsError) setDnsError(null);
                      }}
                      onKeyDown={(e) => {
                        if (e.key === "Enter") addDns();
                      }}
                    />
                    <button type="button" className="btnSecondary" onClick={addDns} style={{ width: 32, padding: 0 }} title={t.addBtnTip}>
                      <IconPlus size={14} />
                    </button>
                  </div>
                  {dnsError && <div className="errLine">{bt(dnsError)}</div>}
                </>
              )}

              <div className="scrollArea">
                {state.config.ag_transport === "warp" && (state.config.custom_proxy_urls?.length ?? 0) > 0 && (
                  <>
                    <div className="sectionHeaderRow">
                      <div className="sectionLabel">
                        {t.proxyFleetTitle(state.config.custom_proxy_urls.length)}
                      </div>
                      <button
                        type="button"
                        className="btnSecondary"
                        style={{ height: 22, padding: "0 8px", fontSize: 10.5 }}
                        onClick={probeCustomProxies}
                        disabled={probingProxies}
                        title={t.probeProxiesTip}
                      >
                        <IconRadar size={11} className={probingProxies ? "spin" : ""} />
                        <span>{probingProxies ? t.probingProxies : t.probeProxiesBtn}</span>
                      </button>
                    </div>
                    {state.config.custom_proxy_urls.map((u, idx) => {
                      const isPrimary = idx === 0;
                      const masked = formatProxyLabel(u);
                      const probe = proxyProbeResults[u];
                      const dotClass = probe ? (probe.ok ? "ok" : "err") : isPrimary ? "ok" : "";
                      return (
                        <div className={`dnsRow ${isPrimary ? "active" : ""}`} key={u}>
                          <span className="dnsRowLeft">
                            <span className={`dot ${dotClass}`} />
                            <span className="dnsHost" title={masked}>
                              {masked}
                            </span>
                          </span>
                          <span className="dnsRowRight">
                            {probe && (
                              probe.ok && probe.latency_ms !== null ? (
                                <span style={{ color: "var(--ok)" }}>
                                  {probe.latency_ms} {t.msUnit}
                                </span>
                              ) : (
                                <span className="dnsReason" style={{ color: "var(--err)" }} title={bt(probe.reason)}>
                                  {bt(probe.reason)}
                                </span>
                              )
                            )}
                            {!isPrimary && (
                              <button
                                type="button"
                                className="iconBtn"
                                onClick={() => selectCustomProxy(u)}
                                title={t.makePrimaryTip}
                              >
                                <IconStar size={12} filled={false} />
                              </button>
                            )}
                            {isPrimary && <IconStar size={12} filled />}
                            <button
                              type="button"
                              className="iconBtn danger"
                              onClick={() => removeCustomProxy(u)}
                              title={t.deleteBtnTip}
                            >
                              <IconTrash size={12} />
                            </button>
                          </span>
                        </div>
                      );
                    })}
                  </>
                )}

                {state.config.custom_doh_urls.length > 0 && (
                  <>
                    <div className="sectionLabel" style={{ marginTop: 4 }}>
                      {t.customServers}
                    </div>
                    {state.config.custom_doh_urls.map((u) => {
                      const isBest = state.config.best_doh_url === u;
                      return (
                        <div className={`dnsRow ${isBest ? "active" : ""}`} key={u}>
                          <span className="dnsRowLeft">
                            <span className={`dot ${isBest ? "ok" : ""}`} />
                            <span className="dnsHost" title={u}>
                              {extractHost(u)}
                            </span>
                          </span>
                          <span className="dnsRowRight">
                            <button type="button" className="iconBtn" onClick={() => selectDns(u)} title={t.selectBtnTip}>
                              <IconStar size={12} filled={isBest} />
                            </button>
                            <button type="button" className="iconBtn danger" onClick={() => removeDns(u)} title={t.deleteBtnTip}>
                              <IconTrash size={12} />
                            </button>
                          </span>
                        </div>
                      );
                    })}
                  </>
                )}

                {state.dns_results.length > 0 ? (
                  <>
                    <div className="sectionLabel" style={{ marginTop: state.config.custom_doh_urls.length ? 10 : 4 }}>
                      {t.resultsCount(state.dns_results.filter((i) => i.ok).length, state.dns_results.length)}
                    </div>
                    {state.dns_results.map((item) => {
                      const isDirectSni = item.url.startsWith("sni://");
                      const isBest =
                        state.config.best_doh_url === item.url ||
                        (isDirectSni && state.network_mode.startsWith("Direct SNI"));
                      const canSelect = item.ok && !isDirectSni;
                      return (
                        <div
                          key={item.url}
                          className={`dnsRow ${canSelect ? "clickable" : ""} ${isBest ? "active" : ""}`}
                          onClick={() => canSelect && selectDns(item.url)}
                          title={`${item.host} — ${bt(item.reason)}`}
                        >
                          <span className="dnsRowLeft">
                            <span className={`dot ${item.ok ? "ok" : "err"}`} />
                            <span className="dnsHost">{item.host}</span>
                          </span>
                          <span className="dnsRowRight">
                            {isBest && <IconStar size={11} filled style={{ color: "var(--ok)" }} />}
                            {item.ok && item.latency_ms !== null ? (
                              <span style={{ color: "var(--ok)" }}>
                                {item.proxy_country ? `${item.proxy_country} · ` : ""}
                                {item.latency_ms} {t.msUnit}
                              </span>
                            ) : (
                              <span className="dnsReason" title={bt(item.reason)}>
                                {bt(item.reason)}
                              </span>
                            )}
                          </span>
                        </div>
                      );
                    })}
                  </>
                ) : (
                  state.config.custom_doh_urls.length === 0 && (
                    <div className="emptyText">{t.dnsEmptyHint}</div>
                  )
                )}
              </div>
            </div>
          )}

          {page === "patches" && (
            <div className="view" key="patches">
              <div className="viewHeader">
                <span className="viewTitle">{t.patchesAndProxy}</span>
                <span className={`viewMeta ${patchTone === "muted" ? "" : patchTone}`}>{bt(state.patch_status)}</span>
              </div>

              <div className="patchActionBlock">
                <p className="patchDesc">{t.patchDesc}</p>
                <div className="launchActions">
                  <button
                    type="button"
                    className={`btnPrimary ${!hasLaunchTarget ? "locked" : ""}`}
                    style={{ width: "auto", padding: "0 13px" }}
                    onClick={applyPatches}
                    disabled={patchingNow || busyNow || !hasLaunchTarget}
                    title={!hasLaunchTarget ? t.chooseAgBtnTip : undefined}
                  >
                    {patchingNow ? (
                      <>
                        <IconSpinner size={13} className="spin" />
                        <span>{t.applying}</span>
                      </>
                    ) : (
                      <>
                        <IconZap size={13} />
                        <span>{t.applyAndClean}</span>
                      </>
                    )}
                  </button>

                  {!hasLaunchTarget && (
                    <button
                      type="button"
                      className="btnJump"
                      onClick={() => {
                        switchMode("antigravity");
                        setPage("antigravity");
                      }}
                    >
                      <span>{t.selectBtn}</span>
                      <IconArrowRight size={12} />
                    </button>
                  )}
                </div>
                {!hasLaunchTarget && <div className="lockNotice">{t.lockNoticeAg}</div>}
              </div>

              <div className="scrollArea">
                <div className="sectionLabel" style={{ marginTop: 8 }}>{t.components}</div>
                <div className="kvTable">
                  <div className="kvRow">
                    <span className="kvKey">{t.binaries}</span>
                    <span className="kvVal">language_server*.exe, agy.exe</span>
                  </div>
                  <div className="kvRow">
                    <span className="kvKey">{t.signature}</span>
                    <span className="kvVal">ineligible → inexigible + bin</span>
                  </div>
                  <div className="kvRow">
                    <span className="kvKey">{t.backup}</span>
                    <span className="kvVal">{t.backupAuto}</span>
                  </div>
                  <div className="kvRow">
                    <span className="kvKey">{t.proxyCleanup}</span>
                    <span className="kvVal">Env, WinProxy, settings.json</span>
                  </div>
                  <div className="kvRow">
                    <span className="kvKey">{t.autoRepatch}</span>
                    <span className={`kvVal ${state.config.auto_heal ? "ok" : "muted"}`}>
                      {state.config.auto_heal ? t.active : t.disabled}
                    </span>
                  </div>
                </div>
              </div>
            </div>
          )}

          {page === "settings" && (
            <div className="view" key="settings">
              <div className="viewHeader">
                <span className="viewTitle">{t.navSettings}</span>
                <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                  {savedFlash && <span className="viewMeta ok">{t.saved}</span>}
                  <button
                    type="button"
                    className="btnSecondary"
                    style={{ height: 24, padding: "0 8px", fontSize: 11 }}
                    onClick={checkUpdatesManual}
                    disabled={checkingUpdate}
                    title={t.checkUpdatesTip}
                  >
                    {checkingUpdate ? (
                      <IconSpinner size={11} className="spin" />
                    ) : (
                      <IconDownload size={11} />
                    )}
                    <span>
                      {checkingUpdate
                        ? t.checking
                        : state.update_available
                        ? t.availableVersion(state.update_available.version)
                        : `v${state.app_version}`}
                    </span>
                  </button>
                </div>
              </div>

              <div className="settingsList scrollArea">
                <div className="settingRow" style={{ cursor: "default" }}>
                  <div className="settingLeft">
                    <span className="settingIcon">
                      <IconGlobe size={14} />
                    </span>
                    <div className="settingCopy">
                      <span className="settingTitle">{t.settingLangTitle}</span>
                      <span className="settingSub">{t.settingLangSub}</span>
                    </div>
                  </div>
                  <div className="mtuGroup" onClick={(e) => e.stopPropagation()}>
                    {(
                      [
                        { id: "auto", label: t.langAuto(detectedLang), tip: t.settingLangSub },
                        { id: "en", label: "EN", tip: "English" },
                        { id: "ru", label: "RU", tip: "Русский" },
                        { id: "zh", label: "中文", tip: "简体中文" },
                      ] as { id: LangSetting; label: string; tip: string }[]
                    ).map((opt) => (
                      <button
                        key={opt.id}
                        type="button"
                        className={`mtuBtn ${(state.config.language ?? "auto") === opt.id ? "active" : ""}`}
                        onClick={() => patchConfig({ language: opt.id })}
                        title={opt.tip}
                      >
                        {opt.label}
                      </button>
                    ))}
                  </div>
                </div>

                <div
                  className="settingRow"
                  onClick={() => patchConfig((c) => ({ auto_start_windows: !c.auto_start_windows }))}
                >
                  <div className="settingLeft">
                    <span className="settingIcon">
                      <IconPower size={14} />
                    </span>
                    <div className="settingCopy">
                      <span className="settingTitle">{t.settingAutostartTitle}</span>
                      <span className="settingSub">{t.settingAutostartSub}</span>
                    </div>
                  </div>
                  <Toggle
                    checked={state.config.auto_start_windows}
                    onChange={(v) => patchConfig({ auto_start_windows: v })}
                  />
                </div>

                <div
                  className="settingRow"
                  onClick={() => patchConfig((c) => ({ auto_patch_and_launch: !c.auto_patch_and_launch }))}
                >
                  <div className="settingLeft">
                    <span className="settingIcon">
                      <IconPlay size={12} />
                    </span>
                    <div className="settingCopy">
                      <span className="settingTitle">{t.settingAutoLaunchTitle}</span>
                      <span className="settingSub">{t.settingAutoLaunchSub}</span>
                    </div>
                  </div>
                  <Toggle
                    checked={state.config.auto_patch_and_launch}
                    onChange={(v) => patchConfig({ auto_patch_and_launch: v })}
                  />
                </div>

                <div
                  className="settingRow"
                  onClick={() => patchConfig((c) => ({ minimize_to_tray: !c.minimize_to_tray }))}
                >
                  <div className="settingLeft">
                    <span className="settingIcon">
                      <IconTray size={14} />
                    </span>
                    <div className="settingCopy">
                      <span className="settingTitle">{t.settingTrayTitle}</span>
                      <span className="settingSub">{t.settingTraySub}</span>
                    </div>
                  </div>
                  <Toggle
                    checked={state.config.minimize_to_tray}
                    onChange={(v) => patchConfig({ minimize_to_tray: v })}
                  />
                </div>

                <div
                  className="settingRow"
                  onClick={() => patchConfig((c) => ({ auto_mtu: !c.auto_mtu }))}
                >
                  <div className="settingLeft">
                    <span className="settingIcon">
                      <IconGauge size={14} />
                    </span>
                    <div className="settingCopy">
                      <span className="settingTitle">{t.settingMtuTitle}</span>
                      <span className="settingSub">{t.settingMtuSub}</span>
                    </div>
                  </div>
                  <div style={{ display: "inline-flex", alignItems: "center", gap: 8 }}>
                    <div className="mtuGroup" onClick={(e) => e.stopPropagation()}>
                      {[1280, 1380, 1420].map((val) => (
                        <button
                          key={val}
                          type="button"
                          className={`mtuBtn ${state.config.vpn_mtu === val ? "active" : ""}`}
                          onClick={() => patchConfig({ vpn_mtu: val, auto_mtu: true })}
                        >
                          {val}
                        </button>
                      ))}
                    </div>
                    <Toggle
                      checked={state.config.auto_mtu}
                      onChange={(v) => patchConfig({ auto_mtu: v })}
                    />
                  </div>
                </div>

                <div
                  className="settingRow"
                  onClick={() => patchConfig((c) => ({ auto_heal: !c.auto_heal }))}
                >
                  <div className="settingLeft">
                    <span className="settingIcon">
                      <IconSparkles size={14} />
                    </span>
                    <div className="settingCopy">
                      <span className="settingTitle">{t.settingAutoHealTitle}</span>
                      <span className="settingSub">{t.settingAutoHealSub}</span>
                    </div>
                  </div>
                  <Toggle
                    checked={state.config.auto_heal}
                    onChange={(v) => patchConfig({ auto_heal: v })}
                  />
                </div>

                <div
                  className="settingRow"
                  onClick={() =>
                    patchConfig((c) => ({ freeze_on_network_change: !c.freeze_on_network_change }))
                  }
                >
                  <div className="settingLeft">
                    <span className="settingIcon">
                      <IconSnowflake size={14} />
                    </span>
                    <div className="settingCopy">
                      <span className="settingTitle">{t.settingFreezeTitle}</span>
                      <span className="settingSub">{t.settingFreezeSub}</span>
                    </div>
                  </div>
                  <div style={{ display: "inline-flex", alignItems: "center", gap: 8 }}>
                    <button
                      type="button"
                      className="btnSecondary"
                      style={{ height: 22, padding: "0 8px", fontSize: 10.5 }}
                      onClick={(e) => {
                        e.stopPropagation();
                        testFreeze();
                      }}
                      title={t.testFreezeTip}
                    >
                      {t.testBtn}
                    </button>
                    <Toggle
                      checked={state.config.freeze_on_network_change}
                      onChange={(v) => patchConfig({ freeze_on_network_change: v })}
                    />
                  </div>
                </div>

                <div
                  className="settingRow"
                  onClick={() =>
                    patchConfig((c) => ({ notifications_enabled: !c.notifications_enabled }))
                  }
                >
                  <div className="settingLeft">
                    <span className="settingIcon">
                      <IconBell size={14} />
                    </span>
                    <div className="settingCopy">
                      <span className="settingTitle">{t.settingNotifyTitle}</span>
                      <span className="settingSub">{t.settingNotifySub}</span>
                    </div>
                  </div>
                  <Toggle
                    checked={state.config.notifications_enabled}
                    onChange={(v) => patchConfig({ notifications_enabled: v })}
                  />
                </div>

                <div
                  className="settingRow"
                  onClick={() => patchConfig((c) => ({ wsl_compat: !c.wsl_compat }))}
                >
                  <div className="settingLeft">
                    <span className="settingIcon">
                      <IconTerminal size={14} />
                    </span>
                    <div className="settingCopy">
                      <span className="settingTitle">{t.settingWslTitle}</span>
                      <span className="settingSub">{t.settingWslSub}</span>
                    </div>
                  </div>
                  <Toggle
                    checked={state.config.wsl_compat}
                    onChange={(v) => patchConfig({ wsl_compat: v })}
                  />
                </div>
              </div>
            </div>
          )}

          {page === "logs" && (
            <div className="view" key="logs">
              <div className="viewHeader">
                <span className="viewTitle">{t.logsTitle(state.logs.length)}</span>
                <div className="logActions">
                  <button
                    type="button"
                    className="btnSecondary"
                    style={{ height: 26, fontSize: 11 }}
                    onClick={copyReport}
                    title={t.reportBtnTip}
                  >
                    {reportCopied ? <IconCheck size={12} /> : <IconRadar size={12} />}
                    <span>{reportCopied ? t.reportCopied : t.reportBtn}</span>
                  </button>
                  <button type="button" className="btnSecondary" style={{ height: 26, fontSize: 11 }} onClick={copyLogs}>
                    {copied ? <IconCheck size={12} /> : <IconCopy size={12} />}
                    <span>{copied ? t.copied : t.copy}</span>
                  </button>
                  <button type="button" className="btnSecondary" style={{ height: 26, fontSize: 11 }} onClick={clearLogs}>
                    <IconTrash size={12} />
                    <span>{t.clear}</span>
                  </button>
                </div>
              </div>

              <div className="scrollArea">
                {state.logs.length > 0 ? (
                  state.logs.map((raw, i) => {
                    const { time, text, tone } = parseLog(raw);
                    return (
                      <div className="logLine" key={`${i}-${raw.slice(0, 14)}`}>
                        <span className="logTime">{time ?? "--:--:--"}</span>
                        <span className={`logText ${tone}`}>{text}</span>
                      </div>
                    );
                  })
                ) : (
                  <div className="emptyText">{t.logsEmpty}</div>
                )}
              </div>
            </div>
          )}
        </main>
      </div>
    </div>
  );
}

export default App;
