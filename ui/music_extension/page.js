(() => {
    'use strict';

    function target(input) {
        try {
            const url = new URL(typeof input === 'object' && input.url ? input.url : input, location.href);
            if (url.protocol !== 'https:' || !/^(?:api\.)?music\.yandex\.(ru|com|kz|by|net)$/.test(url.hostname)) return null;
            const legacy = url.pathname.match(/\/tracks\/(\d+)(?::\d+)?\/download-info\/?$/);
            if (!legacy && !/\/(?:get-file-info|resources\/v2\/file-info|download-info)(?:\/batch)?\/?$/.test(url.pathname)) return null;
            const ids = (legacy?.[1] || url.searchParams.get('trackIds') || url.searchParams.get('trackId') || '')
                .split(',').map((id) => id.split(':')[0]).filter((id) => /^\d+$/.test(id));
            const batch = /\/batch\/?$/.test(url.pathname) || ids.length > 1;
            const field = /\/resources\/v2\/file-info/.test(url.pathname) ? 'fileInfo' : 'downloadInfo';
            return ids.length && ids.length <= 100 ? {ids, batch, field, quality: url.searchParams.get('quality')} : null;
        } catch (_) { return null; }
    }

    let counter = 0;
    const pending = new Map();
    const kinds = ['tracks', 'albums', 'artists'];
    const emptyIDs = () => Object.fromEntries(kinds.map((kind) => [kind, []]));
    const metadata = new Map();
    let badgeFrame = 0;
    let badgeObserver;
    const patchedTitles = new Map();
    const awaiting = new Set();
    let active = false;
    const idOf = (value) => /^\d+(?::\d+)?$/.test(String(value)) ? String(value).split(':')[0] : '';

    window.addEventListener('message', (event) => {
        const data = event.data;
        if (event.source !== window || event.origin !== location.origin) return;
        if (data?.type === 'evasion-music:reply') pending.get(data.id)?.(data.tracks);
        if (data?.type === 'evasion-music:metadata-reply') pending.get(data.id)?.(data.meta);
        if (data?.type === 'evasion-music:status' && active !== data.enabled) {
            active = data.enabled === true;
            metadata.clear();
            scheduleBadges();
        }
    });

    function lookup(ids, type = 'evasion-music:request') {
        return new Promise((resolve) => {
            const id = ++counter;
            const done = (tracks) => {
                clearTimeout(timer);
                pending.delete(id);
                resolve(tracks && typeof tracks === 'object' ? tracks : null);
            };
            const timer = setTimeout(done, 6500);
            pending.set(id, done);
            window.postMessage({type, id, ids}, location.origin);
        });
    }

    function scheduleBadges() {
        if (typeof document === 'undefined' || badgeFrame) return;
        badgeFrame = requestAnimationFrame(() => {
            badgeFrame = 0;
            const missing = new Set();
            badgeObserver?.disconnect();
            for (const [node, item] of patchedTitles) {
                if (active && node.isConnected && idFromLink(item.link) === item.id) continue;
                if (node.textContent === item.title) node.textContent = item.original;
                item.badge?.remove();
                patchedTitles.delete(node);
            }
            if (active) for (const link of document.querySelectorAll('a[data-test-id="TRACK_TITLE"], [class*="Meta_titleContainer"] a[href*="/track/"]')) {
                const id = idFromLink(link);
                if (!id) continue;
                if (!metadata.has(id)) {
                    if (!awaiting.has(id)) missing.add(id);
                    continue;
                }
                const patch = metadata.get(id);
                if (!patch || (!patch.audio && !Object.keys(patch).length)) continue;
                const leaf = link.querySelector('[class*="Meta_title"], span') || link;
                const old = patchedTitles.get(leaf);
                const title = patch.title || leaf.textContent;
                if (leaf.textContent !== title || !old || old.id !== id) {
                    const original = leaf.textContent === old?.title ? old.original : leaf.textContent;
                    if (leaf.textContent !== title) leaf.textContent = title;
                    patchedTitles.set(leaf, {id, link, title, original, badge: old?.badge});
                }
                const item = patchedTitles.get(leaf);
                if (!item.badge?.isConnected) {
                    const badge = document.createElement('span');
                    badge.setAttribute('data-evasion-replaced', '');
                    badge.setAttribute('role', 'img');
                    badge.setAttribute('aria-label', 'Трек подменён Evasion');
                    badge.title = 'Трек подменён Evasion';
                    badge.textContent = '✱';
                    badge.style.cssText = 'display:inline-block;margin-inline-start:5px;font-size:.8em;white-space:nowrap;flex:none;opacity:.8';
                    link.after(badge);
                    item.badge = badge;
                }
            }
            badgeObserver?.observe(document, {childList: true, characterData: true, attributes: true, attributeFilter: ['href'], subtree: true});
            if (active && missing.size) {
                const ids = emptyIDs();
                ids.tracks = [...missing].slice(0, 100);
                for (const id of ids.tracks) awaiting.add(id);
                void lookup(ids, 'evasion-music:metadata').then((meta) => {
                    for (const id of ids.tracks) {
                        awaiting.delete(id);
                        if (active && meta) metadata.set(id, meta.tracks?.[id] || null);
                    }
                    if (meta) scheduleBadges();
                });
            }
        });
    }

    function idFromLink(link) {
        try {
            const url = new URL(link.getAttribute('href'), location.href);
            return idOf(url.searchParams.get('trackId') || url.pathname.match(/\/track\/(\d+)(?:\/|$)/)?.[1]);
        } catch (_) { return ''; }
    }

    if (typeof MutationObserver !== 'undefined') {
        badgeObserver = new MutationObserver(scheduleBadges);
        badgeObserver.observe(document, {childList: true, characterData: true, attributes: true, attributeFilter: ['href'], subtree: true});
    }

    function isMetadataRequest(input) {
        try {
            const url = new URL(typeof input === 'object' && input.url ? input.url : input, location.href);
            return url.protocol === 'https:' && /^(?:api\.)?music\.yandex\.(ru|com|kz|by|net)$/.test(url.hostname) &&
                /(?:^|\/)(?:api|handlers|tracks|albums|artists|landing3|search|playlist|playlists|rotor)(?:\/|\.|$)/i.test(url.pathname);
        } catch (_) { return false; }
    }

    function visitMetadata(value, key, visit) {
        if (Array.isArray(value)) {
            for (const item of value) visitMetadata(item, key, visit);
        } else if (value && typeof value === 'object') {
            const id = idOf(value.id ?? value.trackId ?? value.albumId ?? value.artistId);
            const kind = /(?:artist|artists)$/i.test(key) || (typeof value.name === 'string' && !value.title) ? 'artists'
                : /(?:album|albums)$/i.test(key) || Array.isArray(value.volumes) || 'trackCount' in value ? 'albums'
                : 'tracks';
            if (id && (kind === 'artists' ? typeof value.name === 'string' : typeof value.title === 'string' &&
                (kind === 'albums' || /tracks?|volumes/i.test(key) || value.trackId || 'durationMs' in value ||
                    Array.isArray(value.artists) || Array.isArray(value.albums)))) visit(kind, id, value);
            for (const [child, item] of Object.entries(value)) visitMetadata(item, /^\d+$/.test(child) ? key : child, visit);
        }
    }

    function allowedCover(uri) {
        if (typeof uri !== 'string') return false;
        try {
            const url = new URL(/^[a-z][a-z\d+.-]*:/i.test(uri) ? uri : 'https://' + uri.replace(/^\/\//, ''));
            return url.protocol === 'https:' && !url.username && !url.password && !url.port &&
                ['avatars.mds.yandex.net', 'avatars.yandex.net', 'music-avatars.music.yandex.net',
                    'storage.mds.yandex.net', 'avatars-fast.yandex.net'].includes(url.hostname);
        } catch (_) { return false; }
    }

    async function metadataFor(original) {
        const found = Object.fromEntries(kinds.map((kind) => [kind, new Set()]));
        visitMetadata(original, '', (kind, id) => found[kind].add(id));
        const ids = Object.fromEntries(kinds.map((kind) => [kind, [...found[kind]]]));
        const meta = Object.fromEntries(kinds.map((kind) => [kind, {}]));
        const count = Math.max(...kinds.map((kind) => ids[kind].length));
        if (!count) return null;
        const batches = await Promise.all(Array.from({length: Math.ceil(count / 100)}, (_, index) =>
            lookup(Object.fromEntries(kinds.map((kind) => [kind, ids[kind].slice(index * 100, index * 100 + 100)])),
                'evasion-music:metadata')));
        for (const batch of batches) if (batch) for (const kind of kinds) Object.assign(meta[kind], batch[kind]);
        let changed = false;
        visitMetadata(original, '', (kind, id, item) => {
            const patch = Object.hasOwn(meta[kind], id) && meta[kind][id];
            if (!patch) return;
            if (kind === 'tracks' && active) metadata.set(id, patch);
            for (const key of ['title', 'name', 'coverUri', 'artists']) {
                if (!Object.hasOwn(patch, key)) continue;
                if (key === 'coverUri' && !allowedCover(patch[key])) continue;
                if (key === 'artists') {
                    item.artists = patch.artists.map((artist) => {
                        if (!artist || typeof artist !== 'object' || !Object.hasOwn(artist, 'coverUri') ||
                            allowedCover(artist.coverUri)) return artist;
                        const {coverUri, ...rest} = artist;
                        const originalCover = Array.isArray(item.artists) &&
                            item.artists.find((candidate) => idOf(candidate?.id) === idOf(artist.id))?.coverUri;
                        return originalCover ? {...rest, coverUri: originalCover} : rest;
                    });
                    changed = true;
                    continue;
                }
                item[key] = patch[key];
                changed = true;
            }
        });
        scheduleBadges();
        return changed ? original : null;
    }

    function rewrite(body, request, tracks) {
        if (!tracks) return null;
        let changed = false;
        const defaultID = request.batch ? '' : request.ids[0];
        const decodedID = (item) => String(item?.trackId || item?.realId || '').split(':')[0];
        function info(item, trackId) {
            const url = Object.hasOwn(tracks, trackId) ? tracks[trackId] : null;
            if (typeof url !== 'string' || !url.startsWith('blob:' + location.origin + '/') ||
                !request.ids.includes(trackId)) return item;
            const replacement = {...item, trackId, realId: trackId, quality: item?.quality || request.quality || 'nq',
                codec: 'mp3', bitrate: 320, transport: 'raw', gain: false, url, urls: [url]};
            delete replacement.key;
            delete replacement.error;
            changed = true;
            return replacement;
        }
        function list(items) {
            const entries = Array.isArray(items) ? items : [];
            const seen = new Set(entries.map(decodedID));
            const output = entries.map((item) => info(item, decodedID(item)));
            for (const id of new Set(request.ids)) {
                if (!seen.has(id)) {
                    const replacement = info(null, id);
                    if (replacement) output.push(replacement);
                }
            }
            return output;
        }
        function replace(item) {
            if (Array.isArray(item)) return list(item);
            if (item && typeof item === 'object') {
                const fields = ['result', 'fileInfo', 'fileInfos', 'downloadInfo', 'downloadInfos']
                    .filter((key) => Object.hasOwn(item, key));
                if (fields.length) {
                    const output = {...item};
                    for (const key of fields) {
                        if (key === 'result') output[key] = replace(item[key]);
                        else if (key.endsWith('s')) output[key] = list(item[key]);
                        else output[key] = info(item[key], decodedID(item[key]) || defaultID);
                    }
                    if (changed) delete output.error;
                    return output;
                }
                if (item.url || Array.isArray(item.urls)) return info(item, decodedID(item) || defaultID);
            }
            if (request.batch) return {[request.field + 's']: list(null)};
            return {responseTime: 0, url: '', [request.field]: info(null, defaultID)};
        }
        const output = replace(body);
        return changed ? output : null;
    }

    const nativeFetch = window.fetch;
    window.fetch = async function(input, init) {
        const request = target(input);
        const response = await nativeFetch.apply(this, arguments);
        if (response.status === 0 || (!request && (!response.ok || !isMetadataRequest(input) ||
            !response.headers.get('content-type')?.includes('json')))) return response;
        try {
            const original = await response.clone().json().catch(() => null);
            const result = request ? rewrite(original, request, await lookup(request.ids)) : await metadataFor(original);
            if (!result) return response;
            const headers = new Headers(response.headers);
            for (const name of ['content-length', 'content-encoding', 'etag']) headers.delete(name);
            headers.set('content-type', 'application/json');
            const keepStatus = response.ok && response.status !== 204 && response.status !== 205;
            const modified = new Response(JSON.stringify(result), {
                status: keepStatus ? response.status : 200, statusText: keepStatus ? response.statusText : 'OK', headers,
            });
            for (const name of ['url', 'redirected', 'type']) Object.defineProperty(modified, name, {value: response[name]});
            return modified;
        } catch (_) { return response; }
    };

    const xhr = XMLHttpRequest.prototype;
    const nativeOpen = xhr.open;
    const nativeSend = xhr.send;
    const nativeAbort = xhr.abort;
    const text = Object.getOwnPropertyDescriptor(xhr, 'responseText');
    const body = Object.getOwnPropertyDescriptor(xhr, 'response');
    const status = Object.getOwnPropertyDescriptor(xhr, 'status');
    const statusText = Object.getOwnPropertyDescriptor(xhr, 'statusText');
    const requests = new WeakMap();
    xhr.open = function(method, url, async = true) {
        requests.delete(this);
        const result = nativeOpen.apply(this, arguments);
        const request = async && target(url);
        if (request) requests.set(this, {request});
        return result;
    };
    xhr.send = function(...args) {
        const state = requests.get(this);
        if (!state || this.readyState !== 1 || state.sending) return nativeSend.apply(this, args);
        state.sending = true;
        void lookup(state.request.ids).then((tracks) => {
            if (requests.get(this) !== state) return;
            state.tracks = tracks;
            nativeSend.apply(this, args);
        });
    };
    xhr.abort = function() {
        requests.delete(this);
        return nativeAbort.apply(this, arguments);
    };
    function xhrReplacement(instance) {
        const state = requests.get(instance);
        if (!state?.tracks || instance.readyState !== 4 || !['', 'text', 'json'].includes(instance.responseType)) return null;
        if (!status.get.call(instance)) return null;
        if (!Object.hasOwn(state, 'output')) {
            const json = instance.responseType === 'json';
            let original = null;
            try { original = json ? body.get.call(instance) : JSON.parse(text.get.call(instance)); } catch (_) {}
            state.output = rewrite(original, state.request, state.tracks);
        }
        return state.output;
    }
    Object.defineProperty(xhr, 'responseText', {...text, get() {
        const raw = text.get.call(this);
        const output = xhrReplacement(this);
        return output ? JSON.stringify(output) : raw;
    }});
    Object.defineProperty(xhr, 'response', {...body, get() {
        const raw = body.get.call(this);
        const output = xhrReplacement(this);
        return output ? (this.responseType === 'json' ? output : JSON.stringify(output)) : raw;
    }});
    Object.defineProperty(xhr, 'status', {...status, get() {
        const code = status.get.call(this);
        return (code < 200 || code >= 300 || code === 204 || code === 205) && xhrReplacement(this) ? 200 : code;
    }});
    Object.defineProperty(xhr, 'statusText', {...statusText, get() {
        const code = status.get.call(this);
        return (code < 200 || code >= 300 || code === 204 || code === 205) && xhrReplacement(this) ? 'OK' : statusText.get.call(this);
    }});
})();
