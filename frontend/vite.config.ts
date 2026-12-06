import react from '@vitejs/plugin-react';
import { defineConfig } from 'vitest/config';

// The dashboard calls the backend only through /api. The proxy removes the prefix, so /api/health/live
// reaches the backend's /health/live. Both servers bind to 127.0.0.1, so nothing is exposed to the network.
const apiTarget = process.env.VOXGUARD_API_TARGET ?? 'http://127.0.0.1:8000';

const apiProxy = {
  '/api': {
    target: apiTarget,
    changeOrigin: true,
    rewrite: (path: string) => path.replace(/^\/api/, ''),
  },
};

export default defineConfig({
  plugins: [react()],
  server: { host: '127.0.0.1', port: 5173, strictPort: true, proxy: apiProxy },
  preview: { host: '127.0.0.1', port: 4173, strictPort: true, proxy: apiProxy },
  test: {
    environment: 'node',
    include: ['src/**/*.test.ts'],
  },
});
