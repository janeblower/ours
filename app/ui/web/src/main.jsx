import { flush } from 'solid-js';
import { render } from '@solidjs/web';
import './style.css';
import * as store from './store.js';
import * as graph from './graph.js';
import { App, tab } from './App.jsx';
import { showConnection } from './Connections.jsx';

render(() => <App />, document.getElementById('root'));
store.start();
// The browser checks in tests/dashboard read and drive the page through this; they ask for it
// before the page loads, so another script on the page does not get the API ready-made.
if (window.oursChecks === true) window.ours = { store, graph, tab, showConnection, flush };
