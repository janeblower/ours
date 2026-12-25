import { flush } from 'solid-js';
import { render } from '@solidjs/web';
import './style.css';
import './css/access.css';
import './css/overview.css';
import './css/connections.css';
import './css/graph.css';
import './css/config.css';
import './css/clients.css';
import './css/adblock.css';
import * as store from './store.js';
import * as graph from './graph.js';
import * as trace from './trace.js';
import { App, tab } from './App.jsx';
import { showConnection } from './Connections.jsx';

render(() => <App />, document.getElementById('root'));
store.start();
// The browser checks in tests/dashboard read and drive the page through this; they ask for it
// before the page loads, so another script on the page does not get the API ready-made.
if (window.oursChecks === true) window.ours = { store, graph, trace, tab, showConnection, flush };
