'use strict';

const byID = id => document.getElementById(id);
const catalog = byID('routes');
const panel = byID('operation');
const methods = ['get', 'post', 'put', 'patch', 'delete', 'head', 'options', 'trace', 'query'];
let documentAPI;
let operations = [];
let selected;

function element(tag, value, parent) {
    const node = document.createElement(tag);
    if (value !== undefined) node.textContent = value;
    if (parent) parent.append(node);
    return node;
}

function sample(schema, active = new Set(), depth = 0) {
    if (!schema || depth > 12) return null;
    if (schema.example !== undefined) return schema.example;
    if (schema.default !== undefined) return schema.default;
    const nested = field => sample(field, active, depth + 1);
    if (schema.$ref) {
        const prefix = '#/components/schemas/';
        if (!schema.$ref.startsWith(prefix) || active.has(schema.$ref)) return null;
        active.add(schema.$ref);
        const name = schema.$ref.slice(prefix.length);
        const result = nested(documentAPI.components?.schemas?.[name]);
        active.delete(schema.$ref);
        return result;
    }
    if (schema.allOf?.length) return nested(schema.allOf[0]);
    if (schema.anyOf?.length) return nested(schema.anyOf.find(item => item.type !== 'null'));
    if (schema.enum?.length) return schema.enum[0];
    if (schema.type === 'object') return Object.fromEntries(Object.entries(schema.properties || {}).map(([key, field]) => [key, nested(field)]));
    if (schema.type === 'array') return Array.from({length: Math.min(schema.minItems ?? 1, 16)}, () => nested(schema.items));
    if (schema.type === 'integer' || schema.type === 'number') return schema.minimum ?? 0;
    if (schema.type === 'boolean') return true;
    if (schema.format === 'date-time') return '2026-01-01T00:00:00Z';
    return schema.type === 'string' ? 'ejemplo' : null;
}

function renderCatalog() {
    catalog.replaceChildren();
    const search = byID('search').value.toLowerCase();
    const method = byID('method').value;
    for (const route of operations) {
        if ((method && route.method !== method) || !route.label.toLowerCase().includes(search)) continue;
        const button = element('button', undefined, catalog);
        button.type = 'button';
        button.setAttribute('aria-current', String(route === selected));
        element('span', route.method, button).className = 'method';
        button.append(document.createTextNode(route.path));
        button.onclick = () => { selected = route; showRoute(route); renderCatalog(); };
    }
    if (!catalog.childElementCount) element('p', 'No hay rutas para este filtro.', catalog);
}

function labeled(form, label, type = 'text') {
    const wrapper = element('label', label, form);
    const field = element(type === 'textarea' ? 'textarea' : 'input', undefined, wrapper);
    if (type !== 'textarea') field.type = type;
    return field;
}

const shellQuote = value => "'" + value.replaceAll("'", "'\"'\"'") + "'";

function showRoute(route) {
    panel.replaceChildren();
    element('h1', route.label, panel);
    const op = route.operation;
    if (op.summary || op.description) element('p', op.summary || op.description, panel);
    const form = element('form', undefined, panel);
    const fields = (op.parameters || []).filter(p => ['path', 'query', 'header'].includes(p.in)).map(p => {
        const input = labeled(form, p.name + ' · ' + p.in);
        input.required = !!p.required;
        input.placeholder = p.description || p.schema?.type || '';
        return {p, input};
    });
    const token = labeled(form, 'Token Bearer (opcional)', 'password');
    token.autocomplete = 'off';
    const methodAllowsBody = !['GET', 'HEAD'].includes(route.method);
    let body;
    const media = op.requestBody?.content?.['application/json'];
    if (methodAllowsBody) {
        body = labeled(form, 'Cuerpo JSON', 'textarea');
        body.required = !!op.requestBody?.required;
        if (media) {
            const value = media.example ?? sample(media.schema);
            body.value = JSON.stringify(value ?? {}, null, 2);
        }
    }
    const submit = element('button', 'Enviar solicitud', form);
    submit.className = 'send';
    submit.type = 'submit';
    element('h2', 'Ejemplo cURL', panel);
    const curl = element('pre', undefined, panel);
    element('h2', 'Respuestas del contrato', panel);
    for (const [code, response] of Object.entries(op.responses || {})) {
        const row = element('details', undefined, panel);
        element('summary', code + ' · ' + (response.description || ''), row);
        const content = response.content?.['application/json'];
        if (content) element('pre', JSON.stringify(content.example ?? sample(content.schema), null, 2), row);
    }
    element('h2', 'Resultado', panel);
    const status = element('p', 'Aún no has enviado una solicitud.', panel);
    status.setAttribute('role', 'status');
    const result = element('pre', '', panel);
    function build(example) {
        let path = route.path;
        const query = new URLSearchParams();
        const headers = new Headers();
        for (const {p, input} of fields) {
            const value = input.value;
            if (p.in === 'path') {
                if (value === '.' || value === '..' || /[\\/]/.test(value)) throw new Error('Usa un valor de ruta sin barras ni segmentos de navegación.');
                path = path.replaceAll('{' + p.name + '}', encodeURIComponent(value || (example ? p.name : '')));
            } else if (value && p.in === 'query') query.append(p.name, value);
            else if (value && p.in === 'header') headers.set(p.name, value);
        }
        if (!path.startsWith('/') || path.startsWith('//') || path.includes('\\')) throw new Error('La ruta debe pertenecer a esta aplicación.');
        const url = new URL(path, location.origin);
        if (url.origin !== location.origin) throw new Error('Origen inválido.');
        url.search = query.toString();
        url.hash = '';
        const payload = body?.value.trim() || undefined;
        if (payload) headers.set('Content-Type', 'application/json');
        if (token.value) headers.set('Authorization', example ? 'Bearer <TOKEN>' : 'Bearer ' + token.value.trim());
        return {url, headers, payload};
    }
    function renderExample() {
        try {
            const {url, headers, payload} = build(true);
            curl.textContent = ['curl -X ' + shellQuote(route.method), shellQuote(url.href),
                ...[...headers].map(([key, value]) => '-H ' + shellQuote(key + ': ' + value)),
                ...(payload ? ['--data-binary ' + shellQuote(payload)] : [])].join(' ');
        } catch (error) { curl.textContent = error.message; }
    }
    renderExample();
    form.addEventListener('input', renderExample);
    form.addEventListener('submit', async event => {
        event.preventDefault();
        submit.disabled = true;
        status.textContent = 'Enviando…';
        result.textContent = '';
        const start = performance.now();
        try {
            const {url, headers, payload} = build(false);
            if (payload) {
                try { JSON.parse(payload); } catch { throw new Error('Corrige el JSON antes de enviar.'); }
            }
            const response = await fetch(url, {method: route.method, headers, body: payload, credentials: 'same-origin', redirect: 'manual', signal: AbortSignal.timeout(10000)});
            status.textContent = response.type === 'opaqueredirect' ? 'La ruta devolvió una redirección.' : 'HTTP ' + response.status + ' · ' + Math.round(performance.now() - start) + ' ms';
            const reader = response.body?.getReader();
            const decoder = new TextDecoder();
            let text = '', size = 0;
            if (reader) {
                for (;;) {
                    const {done, value} = await reader.read();
                    if (done) break;
                    const remaining = 65536 - size;
                    text += decoder.decode(value.subarray(0, remaining), {stream: true});
                    size += value.length;
                    if (size >= 65536) { await reader.cancel(); text += '\n[Vista previa limitada a 64 KiB]'; break; }
                    result.textContent = text;
                }
            }
            text += decoder.decode();
            try { text = JSON.stringify(JSON.parse(text), null, 2); } catch { /* Keep text responses. */ }
            result.textContent = text || 'Sin cuerpo';
        } catch (error) {
            status.textContent = error.name === 'TimeoutError' ? 'La solicitud superó los 10 segundos.' : error.message;
        } finally { submit.disabled = false; }
    });
}

async function initialize() {
    try {
        const response = await fetch('/openapi.json', {headers: {Accept: 'application/json'}});
        if (!response.ok) throw new Error('No se pudo cargar el contrato (HTTP ' + response.status + ').');
        documentAPI = await response.json();
        for (const [path, item] of Object.entries(documentAPI.paths || {})) {
            const found = [...methods.filter(method => item[method]).map(method => [method, item[method]]), ...Object.entries(item.additionalOperations || {})];
            for (const [method, operation] of found) {
                operations.push({path, method: method.toUpperCase(), operation, label: method.toUpperCase() + ' ' + path});
            }
        }
        for (const method of [...new Set(operations.map(route => route.method))].sort()) {
            const option = element('option', method, byID('method'));
            option.value = method;
        }
        byID('loading').textContent = 'OpenAPI ' + documentAPI.openapi + ' · ' + operations.length + ' operaciones';
        selected = operations[0];
        if (selected) showRoute(selected);
        renderCatalog();
    } catch (error) { byID('loading').textContent = error.message; }
}
byID('method').onchange = renderCatalog;
byID('search').oninput = renderCatalog;
initialize();
