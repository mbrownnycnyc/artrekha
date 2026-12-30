// Console build version, injected by vite.config.ts at build time: v<package version>+<commit>.
// The commit comes from BUILD_REV (image builds, where .git is not in the context) or git (dev builds).
declare const __APP_VERSION__: string;
export const APP_VERSION: string = typeof __APP_VERSION__ === "string" ? __APP_VERSION__ : "dev";
