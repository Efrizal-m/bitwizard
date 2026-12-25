/** Names this browser for the device list, for example "Firefox di Android". */
export function describeDevice() {
  const ua = navigator.userAgent;
  const pick = (pairs, fallback) => pairs.find(([pattern]) => pattern.test(ua))?.[1] ?? fallback;
  const browser = pick([[/Edg\//, 'Edge'], [/OPR\//, 'Opera'], [/SamsungBrowser/, 'Samsung Internet'], [/Firefox|FxiOS/, 'Firefox'],
    [/Chrome|CriOS/, 'Chrome'], [/Safari/, 'Safari']], 'Browser');
  const system = pick([[/iPhone|iPod/, 'iPhone'], [/iPad/, 'iPad'], [/Android/, 'Android'], [/Windows/, 'Windows'],
    [/Mac OS X/, 'Mac'], [/CrOS/, 'ChromeOS'], [/Linux/, 'Linux']], '');
  return system ? `${browser} di ${system}` : browser;
}
