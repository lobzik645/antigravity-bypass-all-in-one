import { useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import "./Overlay.css";

interface FreezeOverlayPayload {
  seq: number;
  visible: boolean;
  phase: "freezing" | "done" | "warn" | string;
  title: string;
  subtitle: string;
}

declare global {
  interface Window {
    __setFreezeOverlay?: (payload: FreezeOverlayPayload) => void;
  }
}

const isTauriEnv = () => typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;

const previewPayload: FreezeOverlayPayload = {
  seq: 1,
  visible: true,
  phase: "freezing",
  title: "Обнаружен VPN",
  subtitle: "Перехожу в другой режим",
};

const emptyPayload: FreezeOverlayPayload = {
  seq: 0,
  visible: false,
  phase: "freezing",
  title: "",
  subtitle: "",
};

export function Overlay() {
  const [data, setData] = useState<FreezeOverlayPayload>(() =>
    isTauriEnv() ? emptyPayload : previewPayload
  );
  const lastSeqRef = useRef<number>(0);

  useEffect(() => {
    let cancelled = false;

    const applyIfNewer = (payload: FreezeOverlayPayload | null | undefined) => {
      if (cancelled || !payload) return;
      const incomingSeq = typeof payload.seq === "number" ? payload.seq : 0;
      if (incomingSeq < lastSeqRef.current) return;
      lastSeqRef.current = incomingSeq;
      setData(payload);
    };

    window.__setFreezeOverlay = applyIfNewer;

    if (!isTauriEnv()) {
      return () => {
        cancelled = true;
        delete window.__setFreezeOverlay;
      };
    }

    invoke<FreezeOverlayPayload>("get_freeze_overlay_state")
      .then((initial) => applyIfNewer(initial))
      .catch(() => {});

    const unlistenPromise = listen<FreezeOverlayPayload>("freeze-overlay", (e) => {
      applyIfNewer(e.payload);
    });
    return () => {
      cancelled = true;
      delete window.__setFreezeOverlay;
      unlistenPromise.then((u) => u());
    };
  }, []);

  return (
    <div className={`frostRoot ${data.visible ? "shown" : ""}`}>
      <div className="frostTextWrap">
        <div className="frostTitle">{data.title}</div>
        {data.subtitle && <div className="frostSubtitle">{data.subtitle}</div>}
      </div>
    </div>
  );
}
