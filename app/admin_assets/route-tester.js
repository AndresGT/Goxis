'use strict';

function mountRouteTester(container, route) {
    container.replaceChildren();
    function add(tag, text, parent = container) {
        const node = document.createElement(tag);
        node.textContent = text;
        parent.append(node);
        return node;
    }
    function field(label, type, parent) {
        const wrapper = add('label', label, parent);
        wrapper.className = 'route-test-field';
        const input = add(type === 'textarea' ? 'textarea' : 'input', '', wrapper);
        if (type !== 'textarea') input.type = type;
        return input;
    }
    const grid = add('div', '');
    grid.className = 'route-test-grid';
    const form = add('form', '', grid);
    form.className = 'route-test-request';
    add('h2', 'Solicitud', form);
    const pathFields = new Map();
    const segments = route.path.split('/').slice(1).map(segment => {
        const name = segment.startsWith(':') ? segment.slice(1) :
            segment.startsWith('{') && segment.endsWith('}') ? segment.slice(1, -1) : '';
        if (!name) return {literal: segment};
        if (!pathFields.has(name)) {
            const input = field(name + ' · ruta', 'text', form);
            input.required = true;
            pathFields.set(name, input);
        }
        return {name};
    });
    const queryFields = (route.query || []).map(param => {
        const input = field(param.Name + ' · consulta', 'text', form);
        input.required = !!param.Required;
        input.placeholder = param.Description || param.Kind || '';
        return {name: param.Name, input};
    });
    const extraQuery = field('Consulta adicional (clave=valor&otra=valor)', 'text', form);
    const token = field('Token Bearer (opcional)', 'password', form);
    token.autocomplete = 'off';
    const method = route.method.toUpperCase();
    const body = ['GET', 'HEAD'].includes(method) ? null : field('Cuerpo JSON', 'textarea', form);
    if (body && route.example_body !== undefined) {
        body.value = JSON.stringify(route.example_body, null, 2);
        body.required = true;
    }
    const send = add('button', 'Enviar solicitud', form);
    send.type = 'submit';
    send.className = 'primary';
    if (!['GET', 'HEAD', 'OPTIONS', 'TRACE'].includes(method)) {
        add('p', 'Esta solicitud puede modificar datos.', form).className = 'hint';
    }
    const responsePanel = add('section', '', grid);
    responsePanel.className = 'route-test-response';
    add('h2', 'Respuesta', responsePanel);
    const status = add('p', 'Envía una solicitud para ver el resultado.', responsePanel);
    status.className = 'route-test-status';
    status.setAttribute('role', 'status');
    const output = add('pre', '', responsePanel);
    output.hidden = true;
    output.tabIndex = 0;
    output.setAttribute('aria-label', 'Cuerpo de la respuesta');
    output.className = 'route-test-output';
    form.addEventListener('submit', async event => {
        event.preventDefault();
        send.disabled = true;
        output.textContent = '';
        output.hidden = true;
        status.textContent = 'Enviando…';
        const start = performance.now();
        try {
            const path = '/' + segments.map(segment => {
                const value = segment.name ? pathFields.get(segment.name).value : segment.literal;
                if (value === '.' || value === '..' || /[\\/]/.test(value)) {
                    throw new Error('Usa segmentos de ruta sin barras, puntos de navegación ni contrabarras.');
                }
                return encodeURIComponent(value);
            }).join('/');
            const url = new URL(location.origin + path);
            const query = new URLSearchParams(extraQuery.value);
            for (const {name, input} of queryFields) {
                if (input.value !== '') query.set(name, input.value);
            }
            url.search = query.toString();
            const payload = body?.value.trim() || undefined;
            const headers = new Headers();
            if (payload) {
                try { JSON.parse(payload); } catch { throw new Error('Corrige el cuerpo JSON antes de enviar.'); }
                headers.set('Content-Type', 'application/json');
            }
            if (token.value.trim()) headers.set('Authorization', 'Bearer ' + token.value.trim());
            const response = await fetch(url, {method, headers, body: payload, credentials: 'same-origin', redirect: 'manual', signal: AbortSignal.timeout(10000)});
            status.textContent = response.type === 'opaqueredirect' ? 'La ruta devolvió una redirección.' :
                'HTTP ' + response.status + ' · ' + Math.round(performance.now() - start) + ' ms';
            const reader = response.body?.getReader();
            const decoder = new TextDecoder();
            let text = '', remaining = 65536;
            if (reader) {
                for (;;) {
                    const {value, done} = await reader.read();
                    if (done) break;
                    text += decoder.decode(value.subarray(0, remaining), {stream: true});
                    remaining -= value.length;
                    output.hidden = false;
                    output.textContent = text;
                    if (remaining <= 0) {
                        void reader.cancel().catch(() => {});
                        text += '\n[Vista previa limitada a 64 KiB]';
                        break;
                    }
                }
            }
            text += decoder.decode();
            try { text = JSON.stringify(JSON.parse(text), null, 2); } catch { /* Show text as received. */ }
            output.hidden = false;
            output.textContent = text || 'Sin cuerpo';
        } catch (error) {
            status.textContent = error.name === 'TimeoutError' ? 'La solicitud superó los 10 segundos.' : error.message;
        } finally {
            send.disabled = false;
        }
    });
}
