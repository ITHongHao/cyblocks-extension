import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// https://vite.dev/config/
export default defineConfig({
  plugins: [react()],
  // The backend API only accepts requests from the IDE's own origin (port 5173), so fail loudly
  // instead of silently moving to another port when 5173 is taken.
  server: { port: 5173, strictPort: true },
  preview: { port: 4173, strictPort: true },
})
