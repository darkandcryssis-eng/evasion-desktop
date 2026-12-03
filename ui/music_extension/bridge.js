(() => {
    const ping = () => chrome.runtime.sendMessage({type: 'status'})
        .then((enabled) => window.postMessage({type: 'evasion-music:status', enabled: enabled === true}, location.origin))
        .catch(() => window.postMessage({type: 'evasion-music:status', enabled: false}, location.origin));
    void ping();
    setInterval(ping, 3000);
    const cacheLimit = 64 * 1024 * 1024;
    const audio = new Map();
    const inUse = new Map();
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
            let needed = cachedBytes + bytes.length - cacheLimit;
            if (needed > 0) {
                const victims = [];
                for (const [key, older] of audio) {
                    if (inUse.has(key) || !older.url) continue;
                    victims.push([key, older]);
                    needed -= older.bytes;
                    if (needed <= 0) break;
                }
                if (needed > 0) return null;
                for (const [key, older] of victims) {
                    URL.revokeObjectURL(older.url);
                    cachedBytes -= older.bytes;
                    audio.delete(key);
                }
            }
            entry.bytes = bytes.length;
            entry.url = URL.createObjectURL(new Blob([bytes], {type: 'audio/mpeg'}));
            cachedBytes += entry.bytes;
            return entry.url;
        }).catch(() => null).then((url) => {
            if (!url) audio.delete(source);
            return url;
        });
        return entry.pending;
    }
    async function reply(id, sources) {
        const entries = Object.entries(sources || {});
        const urls = new Set(entries.map(([, url]) => url));
        for (const url of urls) inUse.set(url, (inUse.get(url) || 0) + 1);
        try {
            const tracks = sources && Object.fromEntries(await Promise.all(
                entries.map(async ([trackId, url]) => [trackId, await playback(trackId, url)])));
            window.postMessage({type: 'evasion-music:reply', id, tracks}, location.origin);
        } finally {
            for (const url of urls) {
                const count = inUse.get(url);
                if (count === 1) inUse.delete(url);
                else inUse.set(url, count - 1);
            }
        }
    }
    window.addEventListener('message', (event) => {
        const data = event.data;
        if (event.source === window && event.origin === location.origin && data?.type === 'evasion-music:metadata' &&
            Number.isSafeInteger(data.id)) {
            chrome.runtime.sendMessage({type: 'metadata', ids: data.ids})
                .then((meta) => window.postMessage({type: 'evasion-music:metadata-reply', id: data.id, meta}, location.origin))
                .catch(() => {});
            return;
        }
        if (event.source !== window || event.origin !== location.origin || data?.type !== 'evasion-music:request' ||
            !Number.isSafeInteger(data.id) || !Array.isArray(data.ids) || data.ids.length > 100 ||
            !data.ids.every((id) => typeof id === 'string' && /^\d+$/.test(id))) return;
        chrome.runtime.sendMessage({type: 'lookup', ids: data.ids})
            .then((sources) => reply(data.id, sources))
            .catch(() => {});
    });
})();
