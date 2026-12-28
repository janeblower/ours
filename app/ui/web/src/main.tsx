import { flush } from "solid-js";
import { render } from "@solidjs/web";
import "./style.css";
import "./css/access.css";
import "./css/overview.css";
import "./css/connections.css";
import "./css/graph.css";
import "./css/config.css";
import "./css/clients.css";
import "./css/adblock.css";
import * as store from "./store.ts";
import * as graph from "./graph.ts";
import * as trace from "./trace.ts";
import { App, tab } from "./App.tsx";
import { showConnection } from "./Connections.tsx";
import { sure } from "./util.ts";

render(() => <App />, sure(document.getElementById("root")));
store.start();
// The browser checks in tests/dashboard read and drive the page through this; they ask for it
// before the page loads, so another script on the page does not get the API ready-made.
declare global {
  // oxlint-disable-next-line typescript/consistent-type-definitions
  interface Window {
    oursChecks?: boolean;
    ours?: object;
  }
}
if (window.oursChecks === true) {
  window.ours = { store, graph, trace, tab, showConnection, flush };
}
