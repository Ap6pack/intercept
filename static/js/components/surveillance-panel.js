/**
 * Lists plate readers, body cameras and related equipment heard by either scanner.
 * Shown above the Wi-Fi and Bluetooth layouts, only while something matches.
 */
const SurveillancePanel = (function() {
    'use strict';

    const POLL_MS = 5000;
    const SOURCES = { bluetooth: 'Bluetooth', wifi_network: 'Wi-Fi network', wifi_client: 'Wi-Fi device' };
    const panels = [];

    function row(match) {
        const signal = match.rssi != null ? `${match.rssi} dBm` : '--';
        const age = match.age_seconds < 10 ? 'now' : `${Math.round(match.age_seconds)} s ago`;
        return `
            <div class="surveillance-row ${escapeHtml(match.confidence)}">
                <span class="surveillance-confidence">${escapeHtml(match.confidence.toUpperCase())}</span>
                <span class="surveillance-name">${escapeHtml(match.label)}: ${escapeHtml(match.name)}</span>
                <span class="surveillance-meta">${escapeHtml(SOURCES[match.source] || match.source)} · ${escapeHtml(match.address)} · ${escapeHtml(signal)} · ${escapeHtml(age)}</span>
                <span class="surveillance-evidence">${match.evidence.map(escapeHtml).join('. ')}</span>
            </div>`;
    }

    function render(data) {
        const vehicle = data.police_vehicle;
        const html = !data.count ? '' : `
            <div class="surveillance-title">Surveillance equipment nearby <span>${data.count}</span></div>
            ${vehicle ? `<div class="surveillance-vehicle">Possible police vehicle nearby (${escapeHtml(vehicle.confidence)}): ${vehicle.evidence.map(escapeHtml).join(' + ')}. ${escapeHtml(vehicle.note)}</div>` : ''}
            <div class="surveillance-rows">${data.detections.map(row).join('')}</div>
            <div class="surveillance-note">Matches are signatures, not proof. Silent or switched-off equipment does not appear.</div>`;
        panels.forEach(({ panel }) => {
            panel.innerHTML = html;
            panel.hidden = !html;
        });
    }

    async function poll() {
        const visible = panels.some(({ layout }) => layout.offsetParent !== null);
        if (!visible || document.hidden) return;
        try {
            const response = await fetch('/api/surveillance/detections');
            if (response.ok) render(await response.json());
        } catch (error) {
            console.debug('Surveillance panel unavailable', error);
        }
    }

    function init() {
        ['wifiLayoutContainer', 'btLayoutContainer'].forEach((id) => {
            const layout = document.getElementById(id);
            if (!layout) return;
            const panel = document.createElement('div');
            panel.className = 'surveillance-panel';
            panel.hidden = true;
            layout.parentNode.insertBefore(panel, layout);
            // Follow the layout, which the mode switcher shows and hides.
            const follow = () => { panel.classList.toggle('inactive', getComputedStyle(layout).display === 'none'); };
            new MutationObserver(follow).observe(layout, { attributes: true, attributeFilter: ['style', 'class'] });
            follow();
            panels.push({ panel, layout });
        });
        if (panels.length) setInterval(poll, POLL_MS);
    }

    document.addEventListener('DOMContentLoaded', init);
    return { render, poll };
})();
