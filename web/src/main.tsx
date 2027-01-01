import "./analytics/bootstrapConsoleSanitizer";
import React from "react";
import ReactDOM from "react-dom/client";
import App from "./App";
import { initPostHog, maybeLoadSupportWidget } from "./analytics/posthog";
import "./index.css";

initPostHog();
maybeLoadSupportWidget();

ReactDOM.createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>
);
