import React from "react";
import ReactDOM from "react-dom/client";

const isOverlay =
  typeof window !== "undefined" &&
  new URLSearchParams(window.location.search).get("view") === "overlay";

const rootEl = document.getElementById("root") as HTMLElement;

if (isOverlay) {
  import("./Overlay").then(({ Overlay }) => {
    ReactDOM.createRoot(rootEl).render(
      <React.StrictMode>
        <Overlay />
      </React.StrictMode>
    );
  });
} else {
  import("./App").then(({ default: App }) => {
    ReactDOM.createRoot(rootEl).render(
      <React.StrictMode>
        <App />
      </React.StrictMode>
    );
  });
}
