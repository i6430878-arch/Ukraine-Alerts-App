import type { CapacitorConfig } from '@capacitor/cli';

const appUrl = process.env.APP_URL?.trim();
const config: CapacitorConfig = {
  appId: 'ua.alerts.app',
  appName: 'Тривоги України',
  webDir: 'public',
  bundledWebRuntime: false,
  ...(appUrl ? { server: { url: appUrl, cleartext: false, androidScheme: 'https' } } : {}),
  android: { allowMixedContent: false }
};
export default config;
