/**
 * IDS Dashboard — Real-Time WebSocket Client
 * Connects to the Python IDS engine and renders live stats, charts, and logs.
 */

// ============================================================
// Configuration
// ============================================================
const WS_URL = 'ws://localhost:8765';
const RECONNECT_DELAY = 2000;
const MAX_PACKET_ROWS = 80;
const MAX_ALERT_ROWS = 50;

// Chart color palette for processors
const PROC_COLORS = [
    '#00d4ff', '#a855f7', '#00ff88', '#ffaa00',
    '#ff3366', '#06b6d4', '#f472b6', '#84cc16',
    '#fb923c', '#38bdf8', '#c084fc', '#34d399',
    '#fbbf24', '#f87171', '#22d3ee', '#a3e635',
];

// ============================================================
// State
// ============================================================
let ws = null;
let packetsChart = null;
let loadChart = null;
let prevTotalPackets = 0;
let prevTotalAlerts = 0;
let lastUpdateTime = Date.now();
let isRunning = true;

// ============================================================
// DOM References
// ============================================================
const $ = (sel) => document.querySelector(sel);
const connectionStatus = $('#connection-status');
const connectionText = connectionStatus.querySelector('.connection-text');
const processorGrid = $('#processor-grid');
const packetStream = $('#packet-stream');
const alertLog = $('#alert-log');

// ============================================================
// WebSocket Connection
// ============================================================
function connect() {
    ws = new WebSocket(WS_URL);

    ws.onopen = () => {
        connectionStatus.className = 'connection-status connected';
        connectionText.textContent = 'Connected';
        console.log('[WS] Connected to IDS Engine');
    };

    ws.onclose = () => {
        connectionStatus.className = 'connection-status disconnected';
        connectionText.textContent = 'Disconnected';
        console.log('[WS] Disconnected. Reconnecting...');
        setTimeout(connect, RECONNECT_DELAY);
    };

    ws.onerror = () => {
        connectionStatus.className = 'connection-status disconnected';
        connectionText.textContent = 'Error';
    };

    ws.onmessage = (event) => {
        try {
            const data = JSON.parse(event.data);
            updateDashboard(data);
        } catch (e) {
            console.error('[WS] Parse error:', e);
        }
    };
}

// ============================================================
// Dashboard Update
// ============================================================
function updateDashboard(data) {
    const now = Date.now();
    const dt = (now - lastUpdateTime) / 1000;
    lastUpdateTime = now;

    // --- Global Stats ---
    const g = data.global;
    animateValue('total-packets-value', g.total_packets);
    animateValue('total-alerts-value', g.total_alerts);
    animateValue('total-attacks-value', g.total_attacks);
    $('#uptime-value').textContent = formatUptime(g.uptime_seconds);
    $('#queue-size span').textContent = `Queue: ${g.queue_size}`;

    // Trends
    const pps = dt > 0 ? Math.round((g.total_packets - prevTotalPackets) / dt) : 0;
    const apm = dt > 0 ? Math.round(((g.total_alerts - prevTotalAlerts) / dt) * 60) : 0;
    $('#packets-trend span').textContent = `${pps} pkt/s`;
    $('#alerts-trend span').textContent = `${apm} /min`;
    $('#attacks-trend span').textContent = `${g.total_attacks} blocked`;
    prevTotalPackets = g.total_packets;
    prevTotalAlerts = g.total_alerts;

    // --- Processor Cards ---
    updateProcessorCards(data.processors);
    $('#active-processor-count').textContent = `${data.processors.length} Active`;

    // Sync processor dropdown
    const procSelect = $('#processor-count');
    if (parseInt(procSelect.value) !== g.num_processors) {
        procSelect.value = g.num_processors;
    }

    // Attack button state
    const attackBtn = $('#attack-toggle');
    if (g.attack_mode) {
        attackBtn.classList.remove('off');
        attackBtn.querySelector('span').textContent = 'Attacks ON';
    } else {
        attackBtn.classList.add('off');
        attackBtn.querySelector('span').textContent = 'Attacks OFF';
    }

    // Start/Stop button state
    const engineRunning = g.running !== undefined ? g.running : true;
    if (engineRunning !== isRunning) {
        isRunning = engineRunning;
        updateStartStopButtons();
    }

    // --- Charts ---
    updateCharts(data.processors);

    // --- Packet Stream ---
    if (data.recent_packets && data.recent_packets.length > 0) {
        appendPackets(data.recent_packets);
    }

    // --- Alert Log ---
    if (data.recent_alerts && data.recent_alerts.length > 0) {
        appendAlerts(data.recent_alerts);
    }
}

// ============================================================
// Processor Cards
// ============================================================
function updateProcessorCards(processors) {
    const existing = processorGrid.querySelectorAll('.processor-card');
    const existingIds = new Set();
    existing.forEach(card => existingIds.add(card.dataset.id));

    const currentIds = new Set(processors.map(p => String(p.id)));

    // Remove cards for processors that no longer exist
    existing.forEach(card => {
        if (!currentIds.has(card.dataset.id)) {
            card.style.animation = 'cardFadeIn 0.3s ease-out reverse';
            setTimeout(() => card.remove(), 300);
        }
    });

    // Update or create cards
    processors.forEach((proc, idx) => {
        const id = String(proc.id);
        let card = processorGrid.querySelector(`.processor-card[data-id="${id}"]`);

        if (!card) {
            card = createProcessorCard(proc);
            processorGrid.appendChild(card);
        } else {
            updateProcessorCard(card, proc);
        }
    });
}

function createProcessorCard(proc) {
    const card = document.createElement('div');
    card.className = 'processor-card';
    card.dataset.id = String(proc.id);
    card.innerHTML = buildCardHTML(proc);
    return card;
}

function updateProcessorCard(card, proc) {
    card.querySelector('.proc-packets').textContent = proc.packets_processed.toLocaleString();
    card.querySelector('.proc-alerts').textContent = proc.alerts.toLocaleString();
    card.querySelector('.proc-prevented').textContent = proc.prevented.toLocaleString();
    card.querySelector('.proc-pps').textContent = `${proc.load_pps} pkt/s`;

    const loadFill = card.querySelector('.load-bar__fill');
    const loadPercent = Math.min(100, (proc.load_pps / 50) * 100);
    loadFill.style.width = `${loadPercent}%`;

    // Color the load bar based on utilization
    if (loadPercent > 80) {
        loadFill.style.background = 'linear-gradient(90deg, var(--accent-amber), var(--accent-red))';
    } else if (loadPercent > 50) {
        loadFill.style.background = 'linear-gradient(90deg, var(--accent-blue), var(--accent-amber))';
    } else {
        loadFill.style.background = 'linear-gradient(90deg, var(--accent-blue), var(--accent-cyan))';
    }
}

function buildCardHTML(proc) {
    return `
        <div class="processor-card__header">
            <div class="processor-card__id">
                <span class="processor-card__dot"></span>
                Processor ${proc.id}
            </div>
            <span class="processor-card__pps proc-pps">${proc.load_pps} pkt/s</span>
        </div>
        <div class="processor-card__stats">
            <div class="processor-stat">
                <span class="processor-stat__label">Packets Scanned</span>
                <span class="processor-stat__value proc-packets">${proc.packets_processed.toLocaleString()}</span>
            </div>
            <div class="processor-stat">
                <span class="processor-stat__label">Alerts Generated</span>
                <span class="processor-stat__value processor-stat__value--alert proc-alerts">${proc.alerts.toLocaleString()}</span>
            </div>
            <div class="processor-stat">
                <span class="processor-stat__label">Attacks Prevented</span>
                <span class="processor-stat__value processor-stat__value--prevent proc-prevented">${proc.prevented.toLocaleString()}</span>
            </div>
        </div>
        <div class="processor-card__load">
            <span class="processor-card__load-label">Current Load</span>
            <div class="load-bar">
                <div class="load-bar__fill" style="width: 0%"></div>
            </div>
        </div>
    `;
}

// ============================================================
// Charts
// ============================================================
function initCharts() {
    const chartDefaults = {
        responsive: true,
        maintainAspectRatio: false,
        animation: { duration: 400 },
        plugins: {
            legend: {
                display: false,
            },
        },
    };

    // Packets per Processor (Bar Chart)
    const packetsCtx = document.getElementById('packets-chart').getContext('2d');
    packetsChart = new Chart(packetsCtx, {
        type: 'bar',
        data: {
            labels: [],
            datasets: [{
                label: 'Packets',
                data: [],
                backgroundColor: [],
                borderColor: [],
                borderWidth: 1,
                borderRadius: 6,
                borderSkipped: false,
            }],
        },
        options: {
            ...chartDefaults,
            scales: {
                x: {
                    grid: { color: 'rgba(255,255,255,0.04)' },
                    ticks: { color: '#8b92b3', font: { family: "'Inter', sans-serif", size: 11 } },
                },
                y: {
                    grid: { color: 'rgba(255,255,255,0.04)' },
                    ticks: { color: '#8b92b3', font: { family: "'Inter', sans-serif", size: 11 } },
                    beginAtZero: true,
                },
            },
        },
    });

    // Load Distribution (Doughnut Chart)
    const loadCtx = document.getElementById('load-chart').getContext('2d');
    loadChart = new Chart(loadCtx, {
        type: 'doughnut',
        data: {
            labels: [],
            datasets: [{
                data: [],
                backgroundColor: [],
                borderColor: 'rgba(10, 14, 39, 0.8)',
                borderWidth: 2,
                hoverOffset: 8,
            }],
        },
        options: {
            ...chartDefaults,
            cutout: '60%',
            plugins: {
                legend: {
                    display: true,
                    position: 'bottom',
                    labels: {
                        color: '#8b92b3',
                        padding: 12,
                        font: { family: "'Inter', sans-serif", size: 11 },
                        usePointStyle: true,
                        pointStyleWidth: 8,
                    },
                },
            },
        },
    });
}

function updateCharts(processors) {
    if (!packetsChart || !loadChart) return;

    const labels = processors.map(p => `P${p.id}`);
    const packets = processors.map(p => p.packets_processed);
    const loads = processors.map(p => p.load_pps || 1);
    const colors = processors.map((_, i) => PROC_COLORS[i % PROC_COLORS.length]);
    const colorsBg = colors.map(c => c + '88');

    // Update bar chart
    packetsChart.data.labels = labels;
    packetsChart.data.datasets[0].data = packets;
    packetsChart.data.datasets[0].backgroundColor = colorsBg;
    packetsChart.data.datasets[0].borderColor = colors;
    packetsChart.update('none');

    // Update doughnut chart
    loadChart.data.labels = labels;
    loadChart.data.datasets[0].data = loads;
    loadChart.data.datasets[0].backgroundColor = colorsBg;
    loadChart.update('none');
}

// ============================================================
// Packet Stream
// ============================================================
let seenPacketKeys = new Set();

function appendPackets(packets) {
    const wasEmpty = packetStream.querySelector('.panel__empty');
    if (wasEmpty) packetStream.innerHTML = '';

    packets.forEach(pkt => {
        // Deduplicate by creating a key
        const key = `${pkt.timestamp}-${pkt.src_ip}-${pkt.dst_ip}-${pkt.processor_id}`;
        if (seenPacketKeys.has(key)) return;
        seenPacketKeys.add(key);

        // Trim set if too large
        if (seenPacketKeys.size > 500) {
            const arr = Array.from(seenPacketKeys);
            seenPacketKeys = new Set(arr.slice(arr.length - 200));
        }

        const row = document.createElement('div');
        row.className = 'packet-row';

        const protoClass = pkt.protocol === 'TCP' ? 'packet-row__proto--tcp' : 'packet-row__proto--udp';

        row.innerHTML = `
            <span class="packet-row__proto ${protoClass}">${pkt.protocol}</span>
            <span class="packet-row__ips">
                <span class="ip-highlight">${pkt.src_ip}</span> → <span class="ip-highlight">${pkt.dst_ip}</span>
            </span>
            <span class="packet-row__size">${pkt.size}B</span>
            <span class="packet-row__proc">P${pkt.processor_id}</span>
        `;

        packetStream.prepend(row);
    });

    // Trim old rows
    while (packetStream.children.length > MAX_PACKET_ROWS) {
        packetStream.removeChild(packetStream.lastChild);
    }

    $('#packet-stream-count').textContent = `${packetStream.children.length} packets`;
}

// ============================================================
// Alert Log
// ============================================================
let seenAlertKeys = new Set();

function appendAlerts(alerts) {
    const wasEmpty = alertLog.querySelector('.panel__empty');
    if (wasEmpty) alertLog.innerHTML = '';

    alerts.forEach(alert => {
        const key = `${alert.timestamp}-${alert.type}-${alert.src_ip}-${alert.processor_id}`;
        if (seenAlertKeys.has(key)) return;
        seenAlertKeys.add(key);

        if (seenAlertKeys.size > 300) {
            const arr = Array.from(seenAlertKeys);
            seenAlertKeys = new Set(arr.slice(arr.length - 100));
        }

        const row = document.createElement('div');
        const severity = alert.severity === 'critical' ? 'critical' : alert.severity === 'high' ? 'high' : 'medium';
        row.className = `alert-row alert-row--${severity}`;

        let badgeClass = 'alert-row__badge--signature';
        if (alert.type === 'DDoS') badgeClass = 'alert-row__badge--ddos';
        else if (alert.type === 'Brute Force') badgeClass = 'alert-row__badge--bruteforce';

        row.innerHTML = `
            <span class="alert-row__badge ${badgeClass}">${alert.type}</span>
            <div class="alert-row__content">
                <div class="alert-row__message">${escapeHtml(alert.message)}</div>
                <div class="alert-row__meta">
                    <span class="alert-row__ip">${alert.src_ip}</span> →
                    ${alert.dst_ip || ''} •
                    Detected by <span class="alert-row__proc">Processor ${alert.processor_id}</span>
                </div>
            </div>
        `;

        alertLog.prepend(row);
    });

    while (alertLog.children.length > MAX_ALERT_ROWS) {
        alertLog.removeChild(alertLog.lastChild);
    }

    $('#alert-log-count').textContent = `${alertLog.children.length} alerts`;
}

// ============================================================
// Animated Value Counter
// ============================================================
const animatingValues = {};

function animateValue(elementId, target) {
    const el = document.getElementById(elementId);
    if (!el) return;

    const current = parseInt(el.textContent.replace(/,/g, '')) || 0;
    if (current === target) return;

    if (animatingValues[elementId]) {
        cancelAnimationFrame(animatingValues[elementId]);
    }

    const duration = 300;
    const startTime = performance.now();

    function step(timestamp) {
        const progress = Math.min((timestamp - startTime) / duration, 1);
        const eased = 1 - Math.pow(1 - progress, 3); // ease-out cubic
        const value = Math.round(current + (target - current) * eased);
        el.textContent = value.toLocaleString();

        if (progress < 1) {
            animatingValues[elementId] = requestAnimationFrame(step);
        }
    }

    animatingValues[elementId] = requestAnimationFrame(step);
}

// ============================================================
// Utilities
// ============================================================
function formatUptime(seconds) {
    if (seconds < 60) return `${Math.round(seconds)}s`;
    if (seconds < 3600) {
        const m = Math.floor(seconds / 60);
        const s = Math.round(seconds % 60);
        return `${m}m ${s}s`;
    }
    const h = Math.floor(seconds / 3600);
    const m = Math.floor((seconds % 3600) / 60);
    return `${h}h ${m}m`;
}

function escapeHtml(text) {
    const div = document.createElement('div');
    div.textContent = text;
    return div.innerHTML;
}

// ============================================================
// Event Listeners
// ============================================================
$('#processor-count').addEventListener('change', (e) => {
    const count = parseInt(e.target.value);
    if (ws && ws.readyState === WebSocket.OPEN) {
        ws.send(JSON.stringify({ action: 'set_processors', count }));
        // Clear current cards for smooth transition
        processorGrid.innerHTML = '';
        seenPacketKeys.clear();
        seenAlertKeys.clear();
        packetStream.innerHTML = '<div class="panel__empty">Restarting processors...</div>';
        alertLog.innerHTML = '<div class="panel__empty">Restarting processors...</div>';
    }
});

$('#attack-toggle').addEventListener('click', () => {
    if (ws && ws.readyState === WebSocket.OPEN) {
        ws.send(JSON.stringify({ action: 'toggle_attacks' }));
    }
});

$('#stop-btn').addEventListener('click', () => {
    if (ws && ws.readyState === WebSocket.OPEN) {
        ws.send(JSON.stringify({ action: 'stop_engine' }));
        isRunning = false;
        updateStartStopButtons();
    }
});

$('#start-btn').addEventListener('click', () => {
    if (ws && ws.readyState === WebSocket.OPEN) {
        ws.send(JSON.stringify({ action: 'start_engine' }));
        isRunning = true;
        updateStartStopButtons();
        processorGrid.innerHTML = '';
        seenPacketKeys.clear();
        seenAlertKeys.clear();
        packetStream.innerHTML = '<div class="panel__empty">Starting processors...</div>';
        alertLog.innerHTML = '<div class="panel__empty">Starting processors...</div>';
    }
});

function updateStartStopButtons() {
    const stopBtn = $('#stop-btn');
    const startBtn = $('#start-btn');
    if (isRunning) {
        stopBtn.style.display = 'flex';
        startBtn.style.display = 'none';
    } else {
        stopBtn.style.display = 'none';
        startBtn.style.display = 'flex';
    }
}

$('#reset-btn').addEventListener('click', () => {
    if (ws && ws.readyState === WebSocket.OPEN) {
        ws.send(JSON.stringify({ action: 'reset_stats' }));
        processorGrid.innerHTML = '';
        seenPacketKeys.clear();
        seenAlertKeys.clear();
        packetStream.innerHTML = '<div class="panel__empty">Resetting...</div>';
        alertLog.innerHTML = '<div class="panel__empty">Resetting...</div>';
    }
});

// ============================================================
// Initialize
// ============================================================
document.addEventListener('DOMContentLoaded', () => {
    initCharts();
    connect();
});
