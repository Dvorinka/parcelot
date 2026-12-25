import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

export default defineConfig({
	plugins: [react(), tailwindcss()],
	build: {
		rollupOptions: {
			output: {
				manualChunks(id) {
					if (
						id.includes("/node_modules/react/") ||
						id.includes("/node_modules/react-dom/") ||
						id.includes("/node_modules/react-router/") ||
						id.includes("/node_modules/react-router-dom/") ||
						id.includes("/node_modules/scheduler/")
					) {
						return "vendor-react";
					}
					if (
						id.includes("/node_modules/@tanstack/react-query/") ||
						id.includes("/node_modules/@tanstack/query-core/")
					) {
						return "vendor-query";
					}
					return undefined;
				},
			},
		},
	},
	server: {
		port: 5173,
		proxy: { "/api": "http://localhost:18080" },
	},
});
