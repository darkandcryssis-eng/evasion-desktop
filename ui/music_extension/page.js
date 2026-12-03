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
        if (!request || response.status === 0) return response;
        try {
            const tracks = await lookup(request.ids);
            if (!tracks) return response;
            const original = await response.clone().json().catch(() => null);
            const result = rewrite(original, request, tracks);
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
