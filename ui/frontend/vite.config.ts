import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
  plugins: [react()],
  clearScreen: false,
  build: { target: ["es2020", "edge88", "firefox78", "chrome87", "safari14"] },
  server: {
    // Vite и внутренний dev-сервер Wails должны слушать разные порты.
    port: 5174,
    strictPort: true,
  },
});
