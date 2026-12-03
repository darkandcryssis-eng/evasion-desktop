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
            return ids.length && ids.length <= 100 ? {ids, quality: url.searchParams.get('quality')} : null;
        } catch (_) { return null; }
    }

    let counter = 0;
    const pending = new Map();
    window.addEventListener('message', (event) => {
        const data = event.data;
        if (event.source === window && event.origin === location.origin && data?.type === 'evasion-music:reply') {
            pending.get(data.id)?.(data.tracks);
        }
    });

    function lookup(ids) {
        return new Promise((resolve) => {
            const id = ++counter;
            const done = (tracks) => {
                clearTimeout(timer);
                pending.delete(id);
                resolve(tracks && typeof tracks === 'object' ? tracks : null);
            };
            const timer = setTimeout(done, 6500);
            pending.set(id, done);
            window.postMessage({type: 'evasion-music:request', id, ids}, location.origin);
        });
    }

    function rewrite(body, request, tracks) {
        if (!tracks) return null;
        let changed = false;
        function replace(item, defaultID) {
            if (Array.isArray(item)) return item.map((info) => replace(info, defaultID));
            if (!item || typeof item !== 'object') return item;
            const columns = ['result', 'fileInfo', 'fileInfos', 'downloadInfo', 'downloadInfos'];
            const found = columns.filter((key) => Object.hasOwn(item, key));
            if (found.length) {
                return Object.assign({}, item, Object.fromEntries(found.map((key) => [key, replace(item[key], defaultID)])));
            }
            const trackId = String(item.trackId || item.realId || defaultID || '').split(':')[0];
            const url = Object.hasOwn(tracks, trackId) ? tracks[trackId] : null;
            if (typeof url !== 'string' || !url.startsWith('blob:' + location.origin + '/') ||
                !request.ids.includes(trackId) || (!item.url && !Array.isArray(item.urls))) return item;
            const info = {...item, trackId, realId: trackId, quality: item.quality || request.quality || 'nq',
                codec: 'mp3', bitrate: 320, transport: 'raw', gain: false, url, urls: [url]};
            delete info.key;
            changed = true;
            return info;
        }
        const output = replace(body, request.ids.length === 1 ? request.ids[0] : '');
        return changed ? output : null;
    }

    const nativeFetch = window.fetch;
    window.fetch = async function(input, init) {
        const request = target(input);
        const response = await nativeFetch.apply(this, arguments);
        if (!request || !response.ok || response.status === 204) return response;
        try {
            const tracks = await lookup(request.ids);
            if (!tracks) return response;
            const result = rewrite(await response.clone().json(), request, tracks);
            if (!result) return response;
            const headers = new Headers(response.headers);
            for (const name of ['content-length', 'content-encoding', 'etag']) headers.delete(name);
            const modified = new Response(JSON.stringify(result), {status: response.status, statusText: response.statusText, headers});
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
    function xhrOutput(instance, raw, json) {
        const state = requests.get(instance);
        if (!state?.tracks || instance.readyState !== 4 || instance.status < 200 || instance.status >= 300) return raw;
        if (!Object.hasOwn(state, 'output')) {
            try { state.output = rewrite(json ? raw : JSON.parse(raw), state.request, state.tracks); }
            catch (_) { state.output = null; }
        }
        return state.output ? (json ? state.output : JSON.stringify(state.output)) : raw;
    }
    Object.defineProperty(xhr, 'responseText', {...text, get() {
        return xhrOutput(this, text.get.call(this), false);
    }});
    Object.defineProperty(xhr, 'response', {...body, get() {
        const raw = body.get.call(this);
        return ['', 'text', 'json'].includes(this.responseType) ? xhrOutput(this, raw, this.responseType === 'json') : raw;
    }});
})();
