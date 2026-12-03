(() => {
    const ping = () => chrome.runtime.sendMessage({type: 'status'}).catch(() => {});
    void ping();
    setInterval(ping, 3000);
    const audio = new Map();
    let cachedBytes = 0;
    function playback(trackId, source) {
        const existing = audio.get(source);
        if (existing) return existing.pending;
        const entry = {};
        audio.set(source, entry);
        entry.pending = chrome.runtime.sendMessage({type: 'audio', trackId, url: source}).then((encoded) => {
            if (typeof encoded !== 'string') return null;
            const decoded = atob(encoded);
            const bytes = Uint8Array.from(decoded, (character) => character.charCodeAt(0));
            entry.bytes = bytes.length;
            entry.url = URL.createObjectURL(new Blob([bytes], {type: 'audio/mpeg'}));
            cachedBytes += entry.bytes;
            for (const [key, older] of audio) {
                if (cachedBytes <= 64 * 1024 * 1024) break;
                if (older !== entry && older.url) {
                    URL.revokeObjectURL(older.url);
                    cachedBytes -= older.bytes;
                    audio.delete(key);
                }
            }
            return entry.url;
        }).catch(() => null).then((url) => {
            if (!url) audio.delete(source);
            return url;
        });
        return entry.pending;
    }
    window.addEventListener('message', (event) => {
        const data = event.data;
        if (event.source !== window || event.origin !== location.origin || data?.type !== 'evasion-music:request' ||
            !Number.isSafeInteger(data.id) || !Array.isArray(data.ids) || data.ids.length > 100 ||
            !data.ids.every((id) => typeof id === 'string' && /^\d+$/.test(id))) return;
        chrome.runtime.sendMessage({type: 'lookup', ids: data.ids})
            .then(async (sources) => sources && Object.fromEntries(await Promise.all(
                Object.entries(sources).map(async ([id, url]) => [id, await playback(id, url)]))))
            .then((tracks) => window.postMessage({type: 'evasion-music:reply', id: data.id, tracks}, location.origin))
            .catch(() => {});
    });
})();
