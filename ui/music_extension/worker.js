'use strict';

const LIST_URL = 'https://raw.githubusercontent.com/fcensor-data/FkCensorData/refs/heads/main/list_v2.json';
const COMPAT_VERSION = '2.0.0';
let config;
let list;
let metadata;
let listRequest;
let refreshAt = 0;

function compareVersions(a, b) {
    const pa = a.split('.').map(Number);
    const pb = b.split('.').map(Number);
    for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
        const delta = (pa[i] || 0) - (pb[i] || 0);
        if (delta) return Math.sign(delta);
    }
    return 0;
}

function versionSatisfies(actual, constraint) {
    const match = String(constraint).trim().match(/^(>=|<=|!=|[><=^~])?\s*(\d+(?:\.\d+)*)$/);
    const op = match?.[1] || '>=';
    const version = match?.[2] || '0.0.0';
    const cmp = compareVersions(actual, version);
    switch (op) {
        case '>': return cmp > 0;
        case '>=': return cmp >= 0;
        case '<': return cmp < 0;
        case '<=': return cmp <= 0;
        case '=': return cmp === 0;
        case '!=': return cmp !== 0;
        case '^':
        case '~': {
            const parts = version.split('.').map(Number);
            const [major, minor = 0, patch = 0] = parts;
            const upper = op === '^'
                ? (major > 0 || parts.length === 1 ? (major + 1) + '.0.0'
                    : minor > 0 || parts.length === 2 ? '0.' + (minor + 1) + '.0' : '0.0.' + (patch + 1))
                : (parts.length === 1 ? (major + 1) + '.0.0' : major + '.' + (minor + 1) + '.0');
            return cmp >= 0 && compareVersions(actual, upper) < 0;
        }
        default: return false;
    }
}

function parseList(json, meta = {}) {
    let storages = [];
    for (const kind of ['tracks', 'albums', 'artists']) meta[kind] = new Map();
    for (const source of json.sources || []) {
        const supported = source.supportedVersions;
        if (supported && !(Array.isArray(supported) ? supported : String(supported).split('&'))
            .every((c) => versionSatisfies(COMPAT_VERSION, c))) continue;
        for (const kind of Object.keys(meta)) {
            for (const [id, entry] of Object.entries(source[kind] || {})) {
                if (!/^\d+$/.test(id) || !entry || typeof entry !== 'object' || meta[kind].has(id)) continue;
                const fields = kind === 'artists' ? ['name', 'coverUri'] : ['title', 'coverUri', 'artists'];
                const patch = Object.fromEntries(fields.filter((key) => typeof entry[key] === 'string' ||
                    (key === 'artists' && Array.isArray(entry[key]))).map((key) => [key, entry[key]]));
                meta[kind].set(id, patch);
            }
        }
        if (Array.isArray(source.tracksStorages)) storages = [...source.tracksStorages, ...storages];
    }
    const tracks = new Map();
    const add = (id, raw, v) => {
        if (!/^\d+$/.test(id) || tracks.has(id) || typeof raw !== 'string' || !raw) return;
        try {
            const url = new URL(raw.includes('://') ? raw : 'https://' + raw);
            if (url.origin !== 'https://raw.githubusercontent.com' || url.username || url.password ||
                !url.pathname.startsWith('/fcensor-data/')) return;
            if (v !== undefined && v !== null && v !== '') url.searchParams.append('v', String(v));
            tracks.set(id, url.href);
        } catch (_) {}
    };
    for (const storage of storages) {
        const template = storage.urlTemplate;
        for (const [id, entry] of Object.entries(storage.tracks || {})) {
            const raw = entry !== null && typeof entry === 'object' ? entry.url : entry;
            const url = typeof raw === 'number' || (typeof raw === 'string' && !raw.includes('://'))
                ? template?.replace('%%', String(raw)) : raw;
            add(id, url, entry?.v);
        }
        if (!template) continue;
        for (const item of storage.trackIds || []) {
            const id = String(typeof item === 'number' ? item : item?.id);
            add(id, template.replace('%%', id), item?.v);
        }
    }
    return tracks;
}

async function enabled() {
    try {
        config ||= fetch(chrome.runtime.getURL('local-config.json')).then((r) => r.json());
        const {token} = await config;
        if (typeof token !== 'string' || !/^[0-9a-f]{64}$/.test(token)) return false;
        const response = await fetch('http://127.0.0.1:17681/music/status', {
            headers: {'X-Evasion-Music': token}, cache: 'no-store', redirect: 'error', signal: AbortSignal.timeout(800),
        });
        return response.ok && (await response.json()).enabled === true;
    } catch (_) { return false; }
}

function replacements() {
    if (Date.now() >= refreshAt && !listRequest) {
        listRequest = fetch(LIST_URL, {cache: 'no-cache', signal: AbortSignal.timeout(4500)})
            .then((r) => { if (!r.ok) throw new Error('List unavailable'); return r.json(); })
            .then((json) => {
                const meta = {};
                list = parseList(json, meta);
                metadata = meta;
                refreshAt = Date.now() + 600000;
            })
            .catch(() => { refreshAt = Date.now() + 60000; })
            .finally(() => { listRequest = null; });
    }
    return list ? Promise.resolve(list) : Promise.resolve(listRequest).then(() => list);
}

async function audio(url) {
    const cap = 20 * 1024 * 1024;
    const response = await fetch(url, {redirect: 'error', signal: AbortSignal.timeout(5500)});
    if (!response.ok || !response.body || Number(response.headers.get('content-length')) > cap) return null;
    const reader = response.body.getReader();
    const chunks = [];
    let size = 0;
    for (;;) {
        const {value, done} = await reader.read();
        if (done) break;
        size += value.length;
        if (size > cap) {
            await reader.cancel();
            return null;
        }
        for (let offset = 0; offset < value.length; offset += 8192) {
            chunks.push(String.fromCharCode(...value.subarray(offset, offset + 8192)));
        }
    }
    return size ? btoa(chunks.join('')) : null;
}

chrome.runtime.onMessage.addListener((message, sender, reply) => {
    if (!sender.tab || !/^https:\/\/music\.yandex\.(ru|com|kz|by)(\/|$)/.test(sender.url || '')) return;
    const lookup = message?.type === 'lookup';
    const meta = message?.type === 'metadata';
    if (!lookup && !meta && message?.type !== 'status') return;
    void (async () => {
        if (!(await enabled())) return null;
        const pending = replacements();
        if (!lookup && !meta) return true;
        const tracks = await pending;
        if (meta) {
            const result = {};
            for (const kind of ['tracks', 'albums', 'artists']) {
                const ids = message.ids?.[kind];
                if (!Array.isArray(ids) || ids.length > 100) return null;
                result[kind] = Object.fromEntries([...new Set(ids)].flatMap((id) => {
                    if (typeof id !== 'string' || !/^\d+$/.test(id)) return [];
                    const patch = metadata?.[kind].get(id);
                    const audio = kind === 'tracks' && tracks?.has(id);
                    return patch || audio ? [[id, {...patch, ...(audio && {audio: true})}]] : [];
                }));
            }
            return await enabled() ? result : null;
        }
        if (!tracks || !Array.isArray(message.ids) || message.ids.length > 100) return null;
        const ids = [...new Set(message.ids)].filter((id) => tracks.has(id));
        if (!ids.length || !(await enabled())) return null;
        return Object.fromEntries(ids.map((id) => [id, tracks.get(id)]));
    })().then(reply, () => reply(null));
    return true;
});

chrome.runtime.onMessage.addListener((message, sender, reply) => {
    if (message?.type !== 'audio' || !sender.tab ||
        !/^https:\/\/music\.yandex\.(ru|com|kz|by)(\/|$)/.test(sender.url || '')) return;
    void (async () => {
        if (!(await enabled())) return null;
        const tracks = await replacements();
        const url = tracks?.get(message.trackId);
        if (!url || url !== message.url) return null;
        const encoded = await audio(url);
        return encoded && await enabled() ? encoded : null;
    })().then(reply, () => reply(null));
    return true;
});
