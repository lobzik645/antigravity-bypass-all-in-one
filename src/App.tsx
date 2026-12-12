import { useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { getCurrentWindow } from "@tauri-apps/api/window";
import {
  AntigravityLogo,
  BrandLogo,
  IconArrowRight,
  IconBell,
  IconCheck,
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

type Page = "overview" | "antigravity" | "webai" | "dns" | "patches" | "settings" | "logs";
type EditionKey = "ag2" | "ide" | "cli";

interface AppConfig {
  smart_dns_enabled: boolean;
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
  ag2_path: string | null;
  ide_path: string | null;
  cli_path: string | null;
  launch_ag2: boolean;
  launch_ide: boolean;
  launch_cli: boolean;
}

interface HealthReport {
  dnscache_ok: boolean;
  port53_ok: boolean;
  ide_found: boolean;
  network_ok: boolean;
  gpo_nrpt_warning: boolean;
  summary: string;
  issues: string[];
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

const WEB_AI_SERVICES: { id: string; name: string; host: string; url: string; note: string }[] = [
  { id: "chatgpt", name: "ChatGPT", host: "chatgpt.com", url: "https://chatgpt.com/", note: "OpenAI · Sora" },
  { id: "claude", name: "Claude", host: "claude.ai", url: "https://claude.ai/", note: "Anthropic" },
  { id: "gemini", name: "Gemini", host: "gemini.google.com", url: "https://gemini.google.com/", note: "AI Studio" },
  { id: "notebooklm", name: "NotebookLM", host: "notebooklm.google.com", url: "https://notebooklm.google.com/", note: "Google Labs" },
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
  active_dns: string | null;
  last_dns_error: string | null;
  last_auto_heal: string | null;
  retry_prompt: string | null;
  detected_ag2_path: string | null;
  detected_ide_path: string | null;
  detected_cli_path: string | null;
  ag2_path_valid: boolean;
  ide_path_valid: boolean;
  cli_path_valid: boolean;
  health: HealthReport;
  dns_results: DnsProbeItem[];
  logs: string[];
  config: AppConfig;
}

const isTauriEnv = () => typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;

const NAV_ITEMS: { id: Page; label: string; Icon: typeof IconHome }[] = [
  { id: "overview", label: "Обзор", Icon: IconHome },
  { id: "antigravity", label: "Antigravity", Icon: AntigravityLogo },
  { id: "webai", label: "Веб-ИИ", Icon: IconSparkles },
  { id: "dns", label: "Smart DNS", Icon: IconGlobe },
  { id: "patches", label: "Патчи", Icon: IconShield },
  { id: "settings", label: "Настройки", Icon: IconSliders },
  { id: "logs", label: "Журнал", Icon: IconTerminal },
];

const emptyConfig: AppConfig = {
  smart_dns_enabled: true,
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
  ag2_path: null,
  ide_path: null,
  cli_path: null,
  launch_ag2: false,
  launch_ide: false,
  launch_cli: false,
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
    low.includes("заблокирован")
  ) {
    tone = "err";
  } else if (
    low.includes("auto-heal") ||
    low.includes("внимание") ||
    low.includes("нужен vpn") ||
    low.includes("предупрежд") ||
    low.includes("сохраняется")
  ) {
    tone = "warn";
  } else if (
    low.includes("пропатчен") ||
    low.includes("запущен") ||
    low.includes("выбран") ||
    low.includes("ответил") ||
    low.includes("применён") ||
    low.includes("восстановлен") ||
    low.includes("готово")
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
  const [state, setState] = useState<UiState>({
    app_version: "6.2.0",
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
    active_dns: null,
    last_dns_error: null,
    last_auto_heal: null,
    retry_prompt: null,
    detected_ag2_path: null,
    detected_ide_path: null,
    detected_cli_path: null,
    ag2_path_valid: false,
    ide_path_valid: false,
    cli_path_valid: false,
    health: emptyHealth,
    dns_results: [],
    logs: ["Подключение к ядру LunaPatcher..."],
    config: emptyConfig,
  });

  const [dnsInput, setDnsInput] = useState("");
  const [pathDrafts, setPathDrafts] = useState<Record<EditionKey, string>>({
    ag2: "",
    ide: "",
    cli: "",
  });
  const [dnsError, setDnsError] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [probingDns, setProbingDns] = useState(false);
  const [probingWebAi, setProbingWebAi] = useState(false);
  const [webAiResults, setWebAiResults] = useState<Record<string, WebAiProbeItem>>({});
  const [updatingNow, setUpdatingNow] = useState(false);
  const [checkingUpdate, setCheckingUpdate] = useState(false);
  const [repairingDns, setRepairingDns] = useState(false);
  const [patchingNow, setPatchingNow] = useState(false);
  const [launchPending, setLaunchPending] = useState(false);
  const [savedFlash, setSavedFlash] = useState(false);
  const [copied, setCopied] = useState(false);

  const configRef = useRef<AppConfig>(emptyConfig);
  const configQueueRef = useRef<Promise<void>>(Promise.resolve());
  const pendingSavesRef = useRef<number>(0);
  const focusedPathRef = useRef<EditionKey | null>(null);
  const lastSyncedPathsRef = useRef<Record<EditionKey, string>>({ ag2: "", ide: "", cli: "" });
  const webAiProbeGenRef = useRef<number>(0);

  const errorTimerRef = useRef<number | null>(null);
  const savedTimerRef = useRef<number | null>(null);
  const copiedTimerRef = useRef<number | null>(null);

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
    };
    setPathDrafts((prev) => {
      let changed = false;
      const out = { ...prev };
      (["ag2", "ide", "cli"] as EditionKey[]).forEach((k) => {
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
        if (cancelled) return;
        if (!gotLiveUpdate && pendingSavesRef.current === 0) {
          lastSyncedPathsRef.current = {
            ag2: s.config.ag2_path ?? "",
            ide: s.config.ide_path ?? "",
            cli: s.config.cli_path ?? "",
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
    };
  }, []);

  useEffect(() => {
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
        if (pendingSavesRef.current === 0) {
          syncState(next, true);
        }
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
    if (probingDns || repairingDns || state.running_task || !isTauriEnv()) return;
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
    if (repairingDns || probingDns || state.running_task || !isTauriEnv()) return;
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

  const pickPath = async (target: EditionKey) => {
    if (!isTauriEnv()) return;
    try {
      const picked = await invoke<string | null>("pick_ag_path", { target });
      if (picked) {
        lastSyncedPathsRef.current[target] = picked;
        setPathDrafts((prev) => ({ ...prev, [target]: picked }));
        if (target === "ag2") patchConfig({ ag2_path: picked });
        else if (target === "ide") patchConfig({ ide_path: picked });
        else patchConfig({ cli_path: picked });
      }
    } catch (e) {
      showError(e);
    }
  };

  const commitPathDraft = (target: EditionKey) => {
    const raw = pathDrafts[target].trim();
    const nextVal = raw.length > 0 ? raw : null;
    const prevVal =
      target === "ag2"
        ? configRef.current.ag2_path
        : target === "ide"
        ? configRef.current.ide_path
        : configRef.current.cli_path;
    lastSyncedPathsRef.current[target] = nextVal ?? "";
    if (nextVal !== prevVal) {
      if (target === "ag2") patchConfig({ ag2_path: nextVal });
      else if (target === "ide") patchConfig({ ide_path: nextVal });
      else patchConfig({ cli_path: nextVal });
    }
  };

  const clearPathDraft = (target: EditionKey) => {
    lastSyncedPathsRef.current[target] = "";
    setPathDrafts((prev) => ({ ...prev, [target]: "" }));
    if (target === "ag2") patchConfig({ ag2_path: null });
    else if (target === "ide") patchConfig({ ide_path: null });
    else patchConfig({ cli_path: null });
  };

  const addDns = async () => {
    setDnsError(null);
    const trimmed = dnsInput.trim();
    if (!trimmed) return;
    if (!isTauriEnv()) {
      if (!trimmed.startsWith("https://")) {
        setDnsError("URL должен начинаться с https://");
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
    pendingSavesRef.current += 1;
    configQueueRef.current = configQueueRef.current.then(async () => {
      try {
        const next = await invoke<UiState>("add_custom_dns", { url: trimmed });
        pendingSavesRef.current = Math.max(0, pendingSavesRef.current - 1);
        syncState(next, pendingSavesRef.current === 0);
        setDnsInput("");
      } catch (e) {
        pendingSavesRef.current = Math.max(0, pendingSavesRef.current - 1);
        setDnsError(String(e));
      }
    });
  };

  const removeDns = async (url: string) => {
    if (!isTauriEnv()) return;
    pendingSavesRef.current += 1;
    configQueueRef.current = configQueueRef.current.then(async () => {
      try {
        const next = await invoke<UiState>("remove_custom_dns", { url });
        pendingSavesRef.current = Math.max(0, pendingSavesRef.current - 1);
        syncState(next, pendingSavesRef.current === 0);
      } catch (e) {
        pendingSavesRef.current = Math.max(0, pendingSavesRef.current - 1);
        showError(e);
      }
    });
  };

  const selectDns = async (url: string) => {
    if (!isTauriEnv()) return;
    pendingSavesRef.current += 1;
    configQueueRef.current = configQueueRef.current.then(async () => {
      try {
        const next = await invoke<UiState>("select_best_dns", { url });
        pendingSavesRef.current = Math.max(0, pendingSavesRef.current - 1);
        syncState(next, pendingSavesRef.current === 0);
      } catch (e) {
        pendingSavesRef.current = Math.max(0, pendingSavesRef.current - 1);
        showError(e);
      }
    });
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
    } catch {
      // ignore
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

  const activeNavIdx = NAV_ITEMS.findIndex((i) => i.id === page);
  const busyNow = state.running_task || launchPending;

  const hasNetError =
    state.network_mode.includes("УТЕЧКА") ||
    state.network_mode.includes("Ошибка") ||
    state.network_mode.includes("Нужен VPN") ||
    state.network_mode.includes("недоступны") ||
    state.network_mode.includes("заблокированы");

  const vpnActive = state.network_mode.startsWith("VPN");
  const vpnClean = vpnActive && !hasNetError;

  const patchTone =
    state.patch_status === "Применены"
      ? "ok"
      : state.patch_status === "Ошибка" || state.patch_status === "Не найден"
      ? "err"
      : state.patch_status === "Не проверено"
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
    ? state.task_label
    : !hasLaunchTarget
    ? "Не выбран Antigravity"
    : hasNetError
    ? state.network_mode
    : state.ag_running
    ? "Успешно · Работает"
    : "Не запущен";

  const selectedNames: string[] = [];
  if (state.config.launch_ag2) selectedNames.push("2.0");
  if (state.config.launch_ide) selectedNames.push("IDE");
  if (state.config.launch_cli) selectedNames.push("CLI");
  const launchTargetLabel = selectedNames.length > 0 ? selectedNames.join(" + ") : "Не выбран";

  const aiResponseText = state.last_response_at
    ? `${state.last_response_at} (${state.last_response_ms ?? 0} мс)`
    : state.ag_running
    ? "Ожидание ответа..."
    : "Нет ответа";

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
      placeholder: state.detected_ag2_path ?? "Автопоиск Antigravity.exe",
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
      placeholder: state.detected_ide_path ?? "Автопоиск Antigravity IDE.exe",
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
      placeholder: state.detected_cli_path ?? "Автопоиск agy.exe",
      toggle: () => patchConfig((c) => ({ launch_cli: !c.launch_cli })),
    },
  ];

  return (
    <div className="shell">
      {/* Slim Pure-Black Titlebar */}
      <header className="titlebar">
        <div className="titleDrag" data-tauri-drag-region>
          <span className="titleBrand" data-tauri-drag-region>
            <BrandLogo size={14} />
            <span>LunaPatcher</span>
          </span>
        </div>
        <div className="winControls">
          <button type="button" className="winBtn" onClick={minimizeWindow} aria-label="Свернуть" title="Свернуть">
            <IconWinMinimize />
          </button>
          <button
            type="button"
            className="winBtn close"
            onClick={closeWindow}
            aria-label="Закрыть"
            title={state.config.minimize_to_tray ? "Свернуть в трей" : "Закрыть"}
          >
            <IconWinClose />
          </button>
        </div>
      </header>

      <div className="body">
        {/* Minimalist Left Sidebar */}
        <aside className="sidebar">
          <nav className="navList">
            <div className="navIndicator" style={{ transform: `translateY(${Math.max(0, activeNavIdx) * 34}px)` }} />
            {NAV_ITEMS.map(({ id, label, Icon }) => {
              const active = page === id;
              return (
                <button
                  key={id}
                  type="button"
                  className={`navItem ${active ? "active" : ""}`}
                  onClick={() => setPage(id)}
                >
                  <Icon size={14} />
                  <span className="navLabel">{label}</span>
                  {id === "antigravity" && !hasLaunchTarget && <span className="dot warn" title="Выберите редакцию Antigravity" />}
                  {id === "webai" &&
                    state.config.web_ai_enabled &&
                    (vpnClean || Boolean(state.web_proxy_mode)) && (
                      <span className="dot ok" title={state.web_proxy_mode ?? "Обход Веб-ИИ активен"} />
                    )}
                  {id === "webai" && state.config.web_ai_enabled && vpnActive && hasNetError && (
                    <span className="dot err" title={state.network_mode} />
                  )}
                  {id === "dns" && hasNetError && <span className="dot err" title={state.last_dns_error ?? state.network_mode} />}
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
              title="Telegram-канал: https://t.me/LunaPatcherAG"
            >
              <IconTelegram size={12} />
              <span>@LunaPatcherAG</span>
            </button>
            <span className="sideState">
              <span className={`dot ${overallTone} ${busyNow || state.ag_running ? "pulse" : ""}`} />
              <span>{busyNow ? "Запуск" : state.ag_running ? "Активен" : "Ожидание"}</span>
            </span>
          </div>
        </aside>

        {/* Main Content Area — strict zero page scroll */}
        <main className="main">
          {actionError && (
            <div className="errToast" title={actionError} onClick={() => setActionError(null)}>
              <span>{actionError}</span>
              <IconX size={11} />
            </div>
          )}

          {page === "overview" && (
            <div className="view" key="overview">
              <div className="launchBlock">
                <div className="launchHead">
                  <div className="statusLine">
                    <span className={`dot ${overallTone} ${busyNow || state.ag_running ? "pulse" : ""}`} />
                    <span>
                      {busyNow
                        ? state.task_label
                        : !hasLaunchTarget
                        ? "Сначала выберите Antigravity для запуска"
                        : state.ag_running
                        ? "Antigravity запущен"
                        : `Готово · ${launchTargetLabel}`}
                    </span>
                  </div>
                  <div className="heroTitle">Antigravity</div>
                </div>

                <div className="launchActions">
                  <button
                    type="button"
                    className={`btnPrimary ${!hasLaunchTarget ? "locked" : ""}`}
                    onClick={launch}
                    disabled={busyNow || !hasLaunchTarget}
                    title={!hasLaunchTarget ? "Выберите Antigravity 2.0, IDE или CLI во вкладке «Antigravity»" : undefined}
                  >
                    {busyNow ? (
                      <>
                        <IconSpinner size={13} className="spin" />
                        <span>Выполнение...</span>
                      </>
                    ) : (
                      <>
                        <IconPlay size={12} />
                        <span>{state.ag_running ? "Перезапустить" : "Запустить"}</span>
                      </>
                    )}
                  </button>

                  {state.update_available && (
                    <button
                      type="button"
                      className="btnUpdate"
                      onClick={installUpdate}
                      disabled={updatingNow || state.updating_app}
                      title={`Доступна новая версия ${state.update_available.tag} на GitHub — нажмите для автоматического обновления`}
                    >
                      {updatingNow || state.updating_app ? (
                        <>
                          <IconSpinner size={12} className="spin" />
                          <span>Обновление...</span>
                        </>
                      ) : (
                        <>
                          <IconDownload size={12} />
                          <span>Обновить v{state.update_available.version}</span>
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
                      <span>Выбрать Antigravity</span>
                      <IconArrowRight size={12} />
                    </button>
                  ) : (
                    hasNetError && (
                      <button
                        type="button"
                        className="btnSecondary"
                        style={{ height: 36 }}
                        onClick={repairDns}
                        disabled={repairingDns || busyNow}
                        title="Сбросить NRPT/кэш DNS, проверить Dnscache и переподобрать DoH"
                      >
                        <IconWrench size={12} className={repairingDns ? "spin" : ""} />
                        <span>{repairingDns ? "Починка..." : "Починить DNS"}</span>
                      </button>
                    )
                  )}
                </div>
              </div>

              <div className="divider" />

              <div className="sectionLabel">Состояние</div>
              <div className="kvTable">
                <div className="kvRow">
                  <span className="kvKey">Статус</span>
                  <span className={`kvVal ${overallTone}`} title={overallText}>{overallText}</span>
                </div>
                <div className="kvRow">
                  <span className="kvKey">Последний ответ ИИ</span>
                  <span className={`kvVal ${state.last_response_at ? "ok" : "muted"}`}>{aiResponseText}</span>
                </div>
                <div className="kvRow">
                  <span className="kvKey">Language Server</span>
                  <span className={`kvVal ${state.ls_running ? "ok" : "muted"}`}>
                    {state.ls_running ? "Активен" : "Остановлен"}
                  </span>
                </div>
                <div className="kvRow">
                  <span className="kvKey">Патчи</span>
                  <span className={`kvVal ${patchTone}`}>{state.patch_status}</span>
                </div>
                <div className="kvRow">
                  <span className="kvKey">Сеть / DNS</span>
                  <span
                    className={`kvVal ${hasNetError ? "err" : ""}`}
                    title={state.last_dns_error ?? state.network_mode}
                  >
                    {state.network_mode}
                  </span>
                </div>
                {state.config.web_ai_enabled && (
                  <div className="kvRow">
                    <span className="kvKey">Веб-ИИ</span>
                    <span
                      className={`kvVal ${
                        vpnActive && hasNetError
                          ? "err"
                          : vpnClean || state.web_proxy_mode
                          ? "ok"
                          : "muted"
                      }`}
                      title="ChatGPT, Claude, Gemini, NotebookLM, Grok, Copilot — работает через WARP MASQUE + системный PAC"
                    >
                      {vpnActive && hasNetError
                        ? "Утечка VPN"
                        : vpnClean
                        ? "Через VPN"
                        : state.web_proxy_mode ?? "Запуск..."}
                    </span>
                  </div>
                )}
                <div className="kvRow">
                  <span className="kvKey">Система</span>
                  <span
                    className={`kvVal ${
                      state.health.issues.length === 0
                        ? "ok"
                        : !state.health.dnscache_ok || !state.health.port53_ok || state.health.gpo_nrpt_warning
                        ? "err"
                        : "warn"
                    }`}
                    title={state.health.issues.join(" · ") || "Dnscache OK · Порт 53 OK · Antigravity найден"}
                  >
                    {state.health.summary}
                  </span>
                </div>
              </div>

              {state.last_dns_error && hasNetError ? (
                <button
                  type="button"
                  className="dnsErrLink"
                  onClick={() => setPage("dns")}
                  title={state.last_dns_error}
                >
                  <IconGlobe size={12} />
                  <span>{state.last_dns_error}</span>
                </button>
              ) : state.retry_prompt ? (
                <div className="retryHint" title={state.retry_prompt}>
                  <IconSparkles size={12} />
                  <span>{state.retry_prompt}</span>
                </div>
              ) : (
                state.last_auto_heal && (
                  <div className="healNote" title={state.last_auto_heal}>
                    <IconSparkles size={12} />
                    <span>{state.last_auto_heal}</span>
                  </div>
                )
              )}
            </div>
          )}

          {page === "antigravity" && (
            <div className="view" key="antigravity">
              <div className="viewHeader">
                <span className="viewTitle">Antigravity</span>
                <span className={`viewMeta ${savedFlash ? "ok" : hasLaunchTarget ? "ok" : "warn"}`}>
                  {savedFlash ? "Сохранено" : launchTargetLabel}
                </span>
              </div>

              <div className="scrollArea editionScroll">
                <div className="editionList">
                  {editions.map((ed) => {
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
                              title={ed.detected ?? "Не найдено автоматически"}
                            >
                              {ed.valid ? "Найден" : "Не найден"}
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
                            title={`Выбрать файл ${ed.title}`}
                          >
                            <IconFolder size={12} />
                            <span>Обзор</span>
                          </button>
                          {showClear && (
                            <button
                              type="button"
                              className="iconBtn danger"
                              onMouseDown={(e) => e.preventDefault()}
                              onClick={() => clearPathDraft(ed.key)}
                              title="Сбросить на автопоиск"
                            >
                              <IconX size={12} />
                            </button>
                          )}
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>

              <div className="agFooter">
                {!hasLaunchTarget ? (
                  <span className="agHint warn">
                    Включите 2.0, IDE или CLI выше, чтобы разблокировать запуск и патч
                  </span>
                ) : (
                  <>
                    <span className="agHint ok">Запуск после патча: {launchTargetLabel}</span>
                    <button
                      type="button"
                      className="btnSecondary"
                      style={{ height: 24, padding: "0 9px", fontSize: 10.5 }}
                      onClick={() => setPage("overview")}
                    >
                      <span>К запуску</span>
                      <IconArrowRight size={11} />
                    </button>
                  </>
                )}
              </div>
            </div>
          )}

          {page === "webai" && (
            <div className="view" key="webai">
              <div className="viewHeader">
                <span className="viewTitle">Веб-ИИ</span>
                <div style={{ display: "inline-flex", alignItems: "center", gap: 8 }}>
                  {state.web_proxy_mode && !vpnActive && (
                    <span className="viewMeta ok" title="Активный транспорт для Веб-ИИ">
                      {state.web_proxy_mode}
                    </span>
                  )}
                  <button
                    type="button"
                    className="btnSecondary"
                    style={{ height: 24, padding: "0 9px", fontSize: 11 }}
                    onClick={checkWebAi}
                    disabled={probingWebAi}
                    title="Проверить реальный HTTPS-доступ ко всем 6 Веб-ИИ прямо сейчас"
                  >
                    <IconRadar size={12} className={probingWebAi ? "spin" : ""} />
                    <span>{probingWebAi ? "Тест..." : "Проверить"}</span>
                  </button>
                  <Toggle
                    checked={state.config.web_ai_enabled}
                    onChange={(v) => patchConfig({ web_ai_enabled: v })}
                  />
                </div>
              </div>

              {state.config.web_ai_enabled && vpnActive && hasNetError && (
                <div className="webAiNotice">
                  <span>Утечка VPN (RU/BY) — смените сервер VPN</span>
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
                        title={`Открыть ${svc.url} в браузере${probe ? ` · ${probe.detail}` : ""}`}
                      >
                        <div className="webAiRowLeft">
                          <span className={`dot ${dotTone}`} />
                          <span className="webAiName">{svc.name}</span>
                          <span className="webAiHost">{svc.host}</span>
                        </div>
                        <div className="webAiRowRight">
                          {probe ? (
                            probe.ok && probe.latency_ms !== null ? (
                              <span className="webAiStat ok">{probe.latency_ms} мс</span>
                            ) : (
                              <span className="webAiStat err" title={probe.detail}>
                                {probe.detail}
                              </span>
                            )
                          ) : (
                            <span className={`webAiStat ${vpnActive && hasNetError ? "err" : routeReady ? "ok" : "muted"}`}>
                              {vpnActive && hasNetError
                                ? "Утечка VPN"
                                : vpnClean
                                ? "VPN"
                                : !state.config.web_ai_enabled
                                ? "Выкл"
                                : routeReady
                                ? svc.note
                                : "Ожидание"}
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
                <span
                  className="webAiHint"
                  title="Веб-ИИ маршрутизируются через Cloudflare WARP MASQUE + системный PAC — Безопасный DNS (DoH) в браузере отключать не нужно, а игры и обычные сайты идут напрямую."
                >
                  WARP MASQUE + PAC · Безопасный DNS (DoH) в браузере можно не отключать
                </span>
              </div>
            </div>
          )}

          {page === "dns" && (
            <div className="view" key="dns">
              <div className="viewHeader">
                <span className="viewTitle">Smart DNS</span>
                <div style={{ display: "inline-flex", alignItems: "center", gap: 8 }}>
                  <span className="viewMeta">DoH + HTTP/2</span>
                  <Toggle
                    checked={state.config.smart_dns_enabled}
                    onChange={(v) => patchConfig({ smart_dns_enabled: v })}
                  />
                </div>
              </div>

              <div className="dnsControls">
                <div className="dnsBest">
                  <span className="dnsBestLabel">Приоритетный сервер</span>
                  <span className="dnsBestHost" title={state.config.best_doh_url ?? undefined}>
                    {state.config.best_doh_url ? extractHost(state.config.best_doh_url) : "Автовыбор при запуске"}
                  </span>
                </div>
                <div className="dnsBtnGroup">
                  <button
                    type="button"
                    className="btnSecondary"
                    onClick={repairDns}
                    disabled={repairingDns || probingDns || busyNow}
                    title="Запустить Dnscache, очистить NRPT/кэш/прокси, сбросить сокеты и переподобрать с bootstrap IP"
                  >
                    <IconWrench size={12} className={repairingDns ? "spin" : ""} />
                    <span>{repairingDns ? "Починка..." : "Починить"}</span>
                  </button>
                  <button
                    type="button"
                    className="btnSecondary"
                    onClick={benchmarkDns}
                    disabled={probingDns || repairingDns || busyNow}
                  >
                    <IconRadar size={13} className={probingDns ? "spin" : ""} />
                    <span>{probingDns ? "Тест..." : "Проверить"}</span>
                  </button>
                </div>
              </div>

              {state.last_dns_error && (
                <div className="dnsDiagBanner" title={state.last_dns_error}>
                  {state.last_dns_error}
                </div>
              )}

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
                <button type="button" className="btnSecondary" onClick={addDns} style={{ width: 32, padding: 0 }} title="Добавить">
                  <IconPlus size={14} />
                </button>
              </div>
              {dnsError && <div className="errLine">{dnsError}</div>}

              <div className="scrollArea">
                {state.config.custom_doh_urls.length > 0 && (
                  <>
                    <div className="sectionLabel" style={{ marginTop: 4 }}>
                      Пользовательские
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
                            <button type="button" className="iconBtn" onClick={() => selectDns(u)} title="Выбрать">
                              <IconStar size={12} filled={isBest} />
                            </button>
                            <button type="button" className="iconBtn danger" onClick={() => removeDns(u)} title="Удалить">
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
                      Результаты ({state.dns_results.filter((i) => i.ok).length}/{state.dns_results.length})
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
                          title={`${item.host} — ${item.reason}`}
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
                                {item.latency_ms} мс
                              </span>
                            ) : (
                              <span className="dnsReason" title={item.reason}>
                                {item.reason}
                              </span>
                            )}
                          </span>
                        </div>
                      );
                    })}
                  </>
                ) : (
                  state.config.custom_doh_urls.length === 0 && (
                    <div className="emptyText">Нажмите «Проверить» или «Починить» (в базе 12 проверенных Smart DNS серверов).</div>
                  )
                )}
              </div>
            </div>
          )}

          {page === "patches" && (
            <div className="view" key="patches">
              <div className="viewHeader">
                <span className="viewTitle">Патчи и прокси</span>
                <span className={`viewMeta ${patchTone === "muted" ? "" : patchTone}`}>{state.patch_status}</span>
              </div>

              <div className="patchActionBlock">
                <p className="patchDesc">
                  Патчит language_server*.exe и agy.exe (ineligible → inexigible + бинарный патч), сохраняет .orig бэкап и чистит прокси 127.0.0.1:53129.
                </p>
                <div className="launchActions">
                  <button
                    type="button"
                    className={`btnPrimary ${!hasLaunchTarget ? "locked" : ""}`}
                    style={{ width: "auto", padding: "0 13px" }}
                    onClick={applyPatches}
                    disabled={patchingNow || busyNow || !hasLaunchTarget}
                    title={!hasLaunchTarget ? "Сначала выберите Antigravity 2.0, IDE или CLI во вкладке «Antigravity»" : undefined}
                  >
                    {patchingNow ? (
                      <>
                        <IconSpinner size={13} className="spin" />
                        <span>Применение...</span>
                      </>
                    ) : (
                      <>
                        <IconZap size={13} />
                        <span>Применить и очистить 53129</span>
                      </>
                    )}
                  </button>

                  {!hasLaunchTarget && (
                    <button
                      type="button"
                      className="btnJump"
                      onClick={() => setPage("antigravity")}
                    >
                      <span>Выбрать</span>
                      <IconArrowRight size={12} />
                    </button>
                  )}
                </div>
                {!hasLaunchTarget && (
                  <div className="lockNotice">
                    Выберите Antigravity 2.0, IDE или CLI во вкладке «Antigravity».
                  </div>
                )}
              </div>

              <div className="scrollArea">
                <div className="sectionLabel" style={{ marginTop: 8 }}>Компоненты</div>
                <div className="kvTable">
                  <div className="kvRow">
                    <span className="kvKey">Бинарники</span>
                    <span className="kvVal">language_server*.exe, agy.exe</span>
                  </div>
                  <div className="kvRow">
                    <span className="kvKey">Сигнатура</span>
                    <span className="kvVal">ineligible → inexigible + bin</span>
                  </div>
                  <div className="kvRow">
                    <span className="kvKey">Бэкап</span>
                    <span className="kvVal">*.orig (автоматически)</span>
                  </div>
                  <div className="kvRow">
                    <span className="kvKey">Очистка прокси</span>
                    <span className="kvVal">Env, WinProxy, settings.json</span>
                  </div>
                  <div className="kvRow">
                    <span className="kvKey">Авто-перепатч</span>
                    <span className={`kvVal ${state.config.auto_heal ? "ok" : "muted"}`}>
                      {state.config.auto_heal ? "Активен" : "Выключен"}
                    </span>
                  </div>
                </div>
              </div>
            </div>
          )}

          {page === "settings" && (
            <div className="view" key="settings">
              <div className="viewHeader">
                <span className="viewTitle">Настройки</span>
                <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                  {savedFlash && <span className="viewMeta ok">Сохранено</span>}
                  <button
                    type="button"
                    className="btnSecondary"
                    style={{ height: 24, padding: "0 8px", fontSize: 11 }}
                    onClick={checkUpdatesManual}
                    disabled={checkingUpdate}
                    title="Проверить новую версию на GitHub Releases"
                  >
                    {checkingUpdate ? (
                      <IconSpinner size={11} className="spin" />
                    ) : (
                      <IconDownload size={11} />
                    )}
                    <span>
                      {checkingUpdate
                        ? "Проверка..."
                        : state.update_available
                        ? `Доступна v${state.update_available.version}`
                        : `v${state.app_version}`}
                    </span>
                  </button>
                </div>
              </div>

              <div className="settingsList scrollArea">
                <div
                  className="settingRow"
                  onClick={() => patchConfig((c) => ({ auto_start_windows: !c.auto_start_windows }))}
                >
                  <div className="settingLeft">
                    <span className="settingIcon">
                      <IconPower size={14} />
                    </span>
                    <div className="settingCopy">
                      <span className="settingTitle">Запуск вместе с Windows</span>
                      <span className="settingSub">Планировщик заданий (без окна UAC)</span>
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
                      <span className="settingTitle">Авто-патч и запуск при старте</span>
                      <span className="settingSub">Запускает выбранные Antigravity при открытии</span>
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
                      <span className="settingTitle">Сворачивать в трей</span>
                      <span className="settingSub">Только при закрытии окна крестиком</span>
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
                      <span className="settingTitle">Auto-MTU (VPN TUN)</span>
                      <span className="settingSub">Фикс TLS handshake timeout</span>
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
                      <span className="settingTitle">Авто-лечение (Watchdog)</span>
                      <span className="settingSub">Контроль прокси 53129, TLS и обновлений</span>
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
                      <span className="settingTitle">Заморозка при смене сети</span>
                      <span className="settingSub">Пауза + сброс сокетов при VPN / сбое DNS</span>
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
                      title="Проверить эффект заморозки"
                    >
                      Тест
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
                      <span className="settingTitle">Уведомления Windows</span>
                      <span className="settingSub">При ошибках, смене VPN и Auto-Heal</span>
                    </div>
                  </div>
                  <Toggle
                    checked={state.config.notifications_enabled}
                    onChange={(v) => patchConfig({ notifications_enabled: v })}
                  />
                </div>
              </div>
            </div>
          )}

          {page === "logs" && (
            <div className="view" key="logs">
              <div className="viewHeader">
                <span className="viewTitle">Журнал ({state.logs.length})</span>
                <div className="logActions">
                  <button type="button" className="btnSecondary" style={{ height: 26, fontSize: 11 }} onClick={copyLogs}>
                    {copied ? <IconCheck size={12} /> : <IconCopy size={12} />}
                    <span>{copied ? "Скопировано" : "Копировать"}</span>
                  </button>
                  <button type="button" className="btnSecondary" style={{ height: 26, fontSize: 11 }} onClick={clearLogs}>
                    <IconTrash size={12} />
                    <span>Очистить</span>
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
                  <div className="emptyText">Журнал пуст</div>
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
