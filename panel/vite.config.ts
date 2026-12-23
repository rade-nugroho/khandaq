import {defineConfig} from 'vite';

const PANEL = 'http://127.0.0.1:9798';

export default defineConfig({
  // `npm run dev` borrows the data of a running `khandaq panel`, which only
  // takes buttons from its own origin.
  server: {proxy: {'/api': {target: PANEL, changeOrigin: true, headers: {origin: PANEL}}}},
  build: {
    // Fixed names, because src/panel.rs puts these three files in the binary.
    rolldownOptions: {output: {codeSplitting: false, entryFileNames: 'panel.js', assetFileNames: 'panel[extname]'}},
  },
});
