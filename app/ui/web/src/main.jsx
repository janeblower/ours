import { flush } from 'solid-js';
import { render } from '@solidjs/web';
import './style.css';
import * as store from './store.js';
import * as graph from './graph.js';
import { App, tab } from './App.jsx';
import { showConnection } from './Connections.jsx';

render(() => <App />, document.getElementById('root'));
store.start();
// The browser checks in tests/dashboard read and drive the page through this.
window.ours = { store, graph, tab, showConnection, flush };
