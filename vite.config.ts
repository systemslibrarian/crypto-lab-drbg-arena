import { defineConfig } from 'vitest/config';
import tailwindcss from '@tailwindcss/vite';
import pyodideAssets from 'crypto-lab-hidden-bit/vite-pyodide';
import pythonKit from 'crypto-lab-hidden-bit/vite-python-kit';

export default defineConfig({
  base: '/crypto-lab-drbg-arena/',
  build: {
    target: 'es2022',
    outDir: 'dist',
    sourcemap: true,
    rollupOptions: { input: { index: 'index.html' } },
  },
  plugins: [
    tailwindcss(),
    pyodideAssets(),
    pythonKit({
      fileName: 'drbg-arena-python-kit.zip',
      prefix: 'drbg-arena-python-kit',
    }),
  ],
  test: {
    include: ['src/**/*.test.ts', 'src/**/*.test.mjs'],
    exclude: ['e2e/**', 'node_modules/**', 'dist/**'],
  },
});
