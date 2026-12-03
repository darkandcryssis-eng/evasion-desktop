export const musicBrowsers = {
  chrome: { name: "Chrome", address: "chrome://extensions" },
  edge: { name: "Edge", address: "edge://extensions" },
  yandex: { name: "Яндекс Браузер", address: "browser://extensions" },
  opera: { name: "Opera", address: "opera://extensions" },
};

export type MusicBrowser = keyof typeof musicBrowsers;

export async function copyAddressAndOpenMusicBrowser(
  browser: MusicBrowser,
  copy: (text: string) => Promise<boolean>,
  open: (browser: MusicBrowser) => Promise<void>,
) {
  if (!await copy(musicBrowsers[browser].address)) throw new Error("Не удалось скопировать адрес страницы расширений");
  await open(browser);
}
