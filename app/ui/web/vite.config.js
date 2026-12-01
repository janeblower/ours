import { defineConfig } from 'vite';
import solid from '@solidjs/vite-plugin';

// The process embeds a fixed list of files (app/ui/build.rs), so the names carry no hashes.
export default defineConfig({
  plugins: [solid()],
  build: {
    outDir: '../assets',
    emptyOutDir: true,
    assetsDir: '',
    modulePreload: false,
    target: 'es2022',
    rolldownOptions: {
      output: { entryFileNames: 'app.js', assetFileNames: a => a.names?.[0]?.endsWith('.css') ? 'style.css' : '[name][extname]' },
    },
  },
  server: { proxy: { '/api': process.env.OURS_ADMIN || 'http://127.0.0.1:9090' } },
});
