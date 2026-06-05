/* --------------------------------------------------------------------------
   AetherSniff SPA Frontend Logic - WebSocket Stream and Live Analytics
-------------------------------------------------------------------------- */

// SPA Unified State Management
const state = {
    // 1. Dashboard View State
    packets: [],
    totalPackets: 0,
    totalVolume: 0,
    activeProtocols: new Set(),
    protocolCounts: {},
    bytesThisSecond: 0,
    packetsThisSecond: 0,
    maxTableRows: 250,
    selectedPacket: null,

    // 2. AI Analyst View State
    selectedModel: localStorage.getItem('aethersniff_ai_model') || '',
    autoAnalyze: localStorage.getItem('aethersniff_auto_analyze') === 'true',
    protocolsFilter: localStorage.getItem('aethersniff_protocols_filter') || '',
    rateLimitSeconds: parseInt(localStorage.getItem('aethersniff_rate_limit') || '10'),
    lastAnalysisTime: 0,
    currentGeneratingCardId: null,

    // 3. Security Alerts View State
    alertsList: [],
    soundEnabled: localStorage.getItem('aethersniff_sound_alerts') !== 'false',
    mitigationModel: localStorage.getItem('aethersniff_mitigation_model') || '',
    currentGeneratingAlertId: null,
    alertCounts: {
        critical: 0,
        high: 0,
        medium: 0,
        low: 0
    },

    // 4. Global AI Stream Routing Target ('inspector', 'analyst', 'alerts')
    currentAiTarget: null,
    accumulatedText: ''
};

// UI Element Caches
const elements = {
    connectionStatus: document.getElementById('connection-status'),
    interfaceSelect: document.getElementById('interface-select'),
    startBtn: document.getElementById('start-btn'),
    stopBtn: document.getElementById('stop-btn'),
    clearBtn: document.getElementById('clear-btn'),
    
    // Dashboard Metrics
    metricTotalPackets: document.getElementById('metric-total-packets'),
    metricTotalVolume: document.getElementById('metric-total-volume'),
    metricBandwidth: document.getElementById('metric-bandwidth'),
    metricProtocolsCount: document.getElementById('metric-protocols-count'),
    tableSearch: document.getElementById('table-search'),
    packetTableBody: document.getElementById('packet-table-body'),
    btnChartVolume: document.getElementById('btn-chart-volume'),
    btnChartProto: document.getElementById('btn-chart-proto'),
    trafficLineChart: document.getElementById('traffic-line-chart'),
    protocolDoughnutChart: document.getElementById('protocol-doughnut-chart'),
    
    // Packet Inspector
    inspectorPlaceholder: document.getElementById('inspector-placeholder'),
    inspectorDetails: document.getElementById('inspector-details'),
    inspectorProtoBadge: document.getElementById('inspector-proto-badge'),
    inspectorPacketNo: document.getElementById('inspector-packet-no'),
    insTime: document.getElementById('ins-time'),
    insSrc: document.getElementById('ins-src'),
    insDst: document.getElementById('ins-dst'),
    insLen: document.getElementById('ins-len'),
    insInfo: document.getElementById('ins-info'),
    inspectorAiModelSelect: document.getElementById('inspector-ai-model-select'),
    aiAnalyzeBtn: document.getElementById('ai-analyze-btn'),
    aiResponseBox: document.getElementById('ai-response-box'),
    aiLoading: document.getElementById('ai-loading'),
    aiTextOutput: document.getElementById('ai-text-output'),

    // AI Analyst Page Elements
    ollamaStatusBadge: document.getElementById('ollama-status-badge'),
    ollamaStatusText: document.getElementById('ollama-status-text'),
    refreshModelsLink: document.getElementById('refresh-models-link'),
    aiModelSelect: document.getElementById('ai-model-select'),
    aiAutoToggle: document.getElementById('ai-auto-toggle'),
    aiFilterProtocols: document.getElementById('ai-filter-protocols'),
    aiRateSlider: document.getElementById('ai-rate-slider'),
    rateLimitVal: document.getElementById('rate-limit-val'),
    clearFeedBtn: document.getElementById('clear-feed-btn'),
    aiFeedViewport: document.getElementById('ai-feed-viewport'),
    aiFeedPlaceholder: document.getElementById('ai-feed-placeholder'),
    aiStatusDesc: document.getElementById('ai-status-desc'),

    // Security Alerts Page Elements
    countCritical: document.getElementById('count-critical'),
    countHigh: document.getElementById('count-high'),
    countMedium: document.getElementById('count-medium'),
    countLow: document.getElementById('count-low'),
    mitigationModelSelect: document.getElementById('mitigation-model-select'),
    clearAlertsBtn: document.getElementById('clear-alerts-btn'),
    toggleSoundBtn: document.getElementById('toggle-sound-btn'),
    alertsFeedViewport: document.getElementById('alerts-feed-viewport'),
    alertsPlaceholder: document.getElementById('alerts-placeholder')
};

// Capturing state variables
let isCapturing = false;
let ws = null;

// Initialize form controls from saved state
if (elements.aiAutoToggle) elements.aiAutoToggle.checked = state.autoAnalyze;
if (elements.aiFilterProtocols) elements.aiFilterProtocols.value = state.protocolsFilter;
if (elements.aiRateSlider) {
    elements.aiRateSlider.value = state.rateLimitSeconds;
    elements.rateLimitVal.textContent = `${state.rateLimitSeconds}s`;
}
updateSoundButtonText();

// --------------------------------------------------------------------------
// SPA Tab Navigation Router
// --------------------------------------------------------------------------
document.querySelectorAll('.header-nav .nav-btn').forEach(btn => {
    btn.addEventListener('click', (e) => {
        e.preventDefault();
        
        // Swap Active Button Style
        document.querySelectorAll('.header-nav .nav-btn').forEach(b => b.classList.remove('active'));
        btn.classList.add('active');

        // Swap Viewport Visibility
        const targetTab = btn.getAttribute('data-tab');
        document.querySelectorAll('.view-panel').forEach(panel => {
            if (panel.id === targetTab) {
                panel.classList.remove('hidden');
            } else {
                panel.classList.add('hidden');
            }
        });
    });
});

// --------------------------------------------------------------------------
// WebSocket Core Client Connection
// --------------------------------------------------------------------------
function connectWebSocket() {
    const wsUri = `ws://${window.location.host || 'localhost:3000'}`;
    ws = new WebSocket(wsUri);

    ws.onopen = () => {
        elements.connectionStatus.classList.remove('disconnected');
        elements.connectionStatus.classList.add('connected');
        elements.connectionStatus.querySelector('.status-text').textContent = 'Connected';
        
        // Fetch Ollama models list as soon as WebSocket is open
        queryOllamaModels();
    };

    ws.onclose = () => {
        elements.connectionStatus.classList.remove('connected');
        elements.connectionStatus.classList.add('disconnected');
        elements.connectionStatus.querySelector('.status-text').textContent = 'Disconnected';
        disableControls();
        setTimeout(connectWebSocket, 3000);
    };

    ws.onerror = (err) => {
        console.error('WebSocket Error:', err);
    };

    ws.onmessage = (event) => {
        const message = JSON.parse(event.data);
        
        switch (message.type) {
            case 'PACKET':
                handleIncomingPacket(message.data);
                break;
            case 'RESET':
                clearDashboardData();
                break;
            case 'INTERFACES':
                populateInterfaces(message.list);
                break;
            case 'STATUS':
                updateCaptureStatus(message.capturing, message.interface);
                break;
            case 'OLLAMA_MODELS':
                populateOllamaModels(message.list, message.error);
                break;
            case 'AI_CHUNK':
                handleAiChunk(message.chunk);
                break;
            case 'AI_DONE':
                handleAiDone();
                break;
            case 'AI_ERROR':
                handleAiError(message.error);
                break;
            case 'ALERT_HISTORY':
                handleAlertHistory(message.list);
                break;
            case 'ALERTS':
                handleNewAlerts(message.list);
                break;
            case 'PACKET_DETAILS':
                handlePacketDetails(message.num, message.details, message.error);
                break;
        }
    };
}

// --------------------------------------------------------------------------
// Capture Controls
// --------------------------------------------------------------------------
function populateInterfaces(list) {
    elements.interfaceSelect.innerHTML = '';
    
    if (list.length === 0) {
        elements.interfaceSelect.innerHTML = '<option value="">No Interfaces Found</option>';
        elements.startBtn.disabled = true;
        return;
    }

    list.forEach(item => {
        const option = document.createElement('option');
        option.value = item.id;
        option.textContent = `${item.id}. ${item.name}`;
        elements.interfaceSelect.appendChild(option);
    });

    if (!isCapturing) {
        elements.startBtn.disabled = false;
    }
}

function updateCaptureStatus(capturing, activeInterface) {
    isCapturing = capturing;
    if (capturing) {
        elements.startBtn.disabled = true;
        elements.stopBtn.disabled = false;
        elements.interfaceSelect.disabled = true;
        if (activeInterface) {
            elements.interfaceSelect.value = activeInterface;
        }
    } else {
        elements.startBtn.disabled = false;
        elements.stopBtn.disabled = true;
        elements.interfaceSelect.disabled = false;
    }
}

function disableControls() {
    elements.startBtn.disabled = true;
    elements.stopBtn.disabled = true;
    elements.interfaceSelect.disabled = true;
    elements.interfaceSelect.innerHTML = '<option value="">Offline</option>';
}

elements.startBtn.addEventListener('click', () => {
    const selectedInterface = elements.interfaceSelect.value;
    if (selectedInterface && ws && ws.readyState === WebSocket.OPEN) {
        ws.send(JSON.stringify({ type: 'START', interface: selectedInterface }));
    }
});

elements.stopBtn.addEventListener('click', () => {
    if (ws && ws.readyState === WebSocket.OPEN) {
        ws.send(JSON.stringify({ type: 'STOP' }));
    }
});

// --------------------------------------------------------------------------
// Live Packet Streaming & Analytics
// --------------------------------------------------------------------------
function handleIncomingPacket(packet) {
    // 1. Update overall statistics
    state.totalPackets++;
    state.totalVolume += packet.len;
    state.bytesThisSecond += packet.len;
    state.packetsThisSecond++;

    // 2. Protocol parsing & tracking
    const proto = packet.proto.toUpperCase();
    state.activeProtocols.add(proto);
    state.protocolCounts[proto] = (state.protocolCounts[proto] || 0) + 1;

    // 3. Update Metric Cards
    elements.metricTotalPackets.textContent = state.totalPackets.toLocaleString();
    elements.metricTotalVolume.textContent = formatBytes(state.totalVolume);
    elements.metricProtocolsCount.textContent = state.activeProtocols.size;

    // 4. Save to rolling packets queue
    state.packets.push(packet);
    if (state.packets.length > state.maxTableRows) {
        state.packets.shift();
    }

    // 5. Render to table
    appendPacketToTable(packet);

    // 6. Push to background rate-limited AI Analyst trigger
    handleAnalystPacketIngest(packet);
}

function appendPacketToTable(packet) {
    const tr = document.createElement('tr');
    tr.dataset.num = packet.num;
    tr.className = 'packet-row';

    const protoClass = getProtoClass(packet.proto);

    tr.innerHTML = `
        <td class="jetbrains">${packet.num}</td>
        <td class="jetbrains">${packet.time.toFixed(4)}</td>
        <td class="jetbrains">${packet.src}</td>
        <td class="jetbrains">${packet.dst}</td>
        <td><span class="proto-tag ${protoClass}">${packet.proto}</span></td>
        <td class="jetbrains">${packet.len}</td>
        <td class="info-cell" title="${escapeHtml(packet.info)}">${escapeHtml(packet.info)}</td>
    `;

    tr.addEventListener('click', () => {
        document.querySelectorAll('.packet-row').forEach(row => row.classList.remove('selected'));
        tr.classList.add('selected');
        showPacketInInspector(packet);
    });

    elements.packetTableBody.appendChild(tr);

    while (elements.packetTableBody.children.length > state.maxTableRows) {
        elements.packetTableBody.removeChild(elements.packetTableBody.firstChild);
    }

    const container = elements.packetTableBody.parentElement.parentElement;
    const isScrolledToBottom = container.scrollHeight - container.clientHeight <= container.scrollTop + 100;
    if (isScrolledToBottom) {
        container.scrollTop = container.scrollHeight;
    }
}

// --------------------------------------------------------------------------
// Packet Inspector Detail Pane
// --------------------------------------------------------------------------
function showPacketInInspector(packet) {
    state.selectedPacket = packet;

    elements.inspectorPlaceholder.classList.add('hidden');
    elements.inspectorDetails.classList.remove('hidden');

    elements.inspectorProtoBadge.className = `proto-badge ${getProtoClass(packet.proto)}`;
    elements.inspectorProtoBadge.textContent = packet.proto;
    elements.inspectorPacketNo.textContent = `Packet #${packet.num}`;
    
    elements.insTime.textContent = packet.time.toFixed(6);
    elements.insSrc.textContent = packet.src;
    elements.insDst.textContent = packet.dst;
    elements.insLen.textContent = `${packet.len} bytes (${(packet.len * 8).toLocaleString()} bits)`;
    elements.insInfo.textContent = packet.info;

    // Reset Inspector AI box
    elements.aiResponseBox.classList.add('hidden');
    elements.aiLoading.classList.add('hidden');
    elements.aiTextOutput.textContent = '';
    elements.aiTextOutput.classList.remove('error');
    elements.aiAnalyzeBtn.disabled = false;

    // Fetch Full Protocol Dissection Tree
    fetchFullPacketDetails(packet.num);
}

function fetchFullPacketDetails(packetNum) {
    const loading = document.getElementById('ins-full-details-loading');
    const display = document.getElementById('ins-full-details');
    
    if (loading && display) {
        loading.classList.remove('hidden');
        display.textContent = 'Querying full dissected packet...';
        display.style.color = 'var(--text-muted)';
    }

    if (ws && ws.readyState === WebSocket.OPEN) {
        ws.send(JSON.stringify({
            type: 'GET_PACKET_DETAILS',
            num: packetNum
        }));
    } else {
        if (loading) loading.classList.add('hidden');
        if (display) display.textContent = 'Offline. Cannot fetch details.';
    }
}

function handlePacketDetails(num, details, error) {
    const loading = document.getElementById('ins-full-details-loading');
    const display = document.getElementById('ins-full-details');
    
    if (loading) loading.classList.add('hidden');
    if (!display) return;

    if (state.selectedPacket && state.selectedPacket.num === num) {
        if (error) {
            display.textContent = `Failed to dissector packet: ${error}`;
            display.style.color = 'var(--accent-red)';
        } else {
            display.textContent = details || 'No protocol tree details available.';
            display.style.color = '#8e9bb5';
        }
    }
}

// --------------------------------------------------------------------------
// AI Analyst Ingestion Pipeline & Settings
// --------------------------------------------------------------------------
function handleAnalystPacketIngest(packet) {
    if (!state.autoAnalyze) return;
    if (state.currentAiTarget) return; // Busy generating another AI block

    // Protocol filter
    if (state.protocolsFilter.trim()) {
        const allowed = state.protocolsFilter.toLowerCase().split(',').map(p => p.trim());
        const proto = packet.proto.toLowerCase();
        const matches = allowed.some(p => proto.includes(p));
        if (!matches) return;
    }

    // Rate Limit Timer
    const now = Date.now();
    const elapsed = (now - state.lastAnalysisTime) / 1000;
    if (elapsed < state.rateLimitSeconds) {
        const remaining = Math.ceil(state.rateLimitSeconds - elapsed);
        elements.aiStatusDesc.textContent = `Throttling (${remaining}s remaining)...`;
        return;
    }

    // Trigger!
    elements.aiStatusDesc.textContent = 'Analyzing Packet...';
    state.lastAnalysisTime = now;
    requestAnalystAnalysis(packet);
}

function requestAnalystAnalysis(packet) {
    if (!ws || ws.readyState !== WebSocket.OPEN) return;

    const model = elements.aiModelSelect.value;
    if (!model) {
        elements.aiStatusDesc.textContent = 'No Model Selected';
        return;
    }

    elements.aiFeedPlaceholder.classList.add('hidden');

    const cardId = `analyst-card-${packet.num}-${Date.now()}`;
    state.currentGeneratingCardId = cardId;
    state.currentAiTarget = 'analyst';
    state.accumulatedText = '';

    const card = document.createElement('div');
    card.id = cardId;
    card.className = 'ai-feed-card severity-benign';

    const protoClass = getProtoClass(packet.proto);

    card.innerHTML = `
        <div class="ai-card-meta">
            <div class="ai-card-badge-group">
                <span class="proto-tag ${protoClass}">${packet.proto}</span>
                <span class="jetbrains" style="font-size: 12px; font-weight: 600; color: var(--text-secondary);">Packet #${packet.num}</span>
            </div>
            <div style="font-size: 11px; color: var(--text-secondary); display: flex; gap: 10px;">
                <span>Len: <strong class="jetbrains">${packet.len} B</strong></span>
                <span>Time: <strong class="jetbrains">${packet.time.toFixed(4)}s</strong></span>
            </div>
            <div class="jetbrains" style="width: 100%; font-size: 11px; margin-top: 6px; color: var(--text-secondary); display: flex; justify-content: space-between; border-top: 1px dashed rgba(255,255,255,0.03); padding-top: 6px;">
                <span>Src: <strong>${packet.src}</strong></span>
                <span>→</span>
                <span>Dst: <strong>${packet.dst}</strong></span>
            </div>
            <div class="info-cell" style="width: 100%; font-size: 11.5px; margin-top: 4px; padding: 4px 8px; background: rgba(0,0,0,0.15); border-radius: 4px; color: var(--text-muted);">
                ${escapeHtml(packet.info)}
            </div>
        </div>
        <div class="ai-card-summary">
            <div class="ai-loading" style="font-size: 12.5px;">
                <i data-lucide="loader-2" class="spin-icon"></i> Asking AI Analyst...
            </div>
            <div class="ai-card-text" style="display: none;"></div>
        </div>
    `;

    elements.aiFeedViewport.insertBefore(card, elements.aiFeedViewport.firstChild);
    lucide.createIcons();

    ws.send(JSON.stringify({
        type: 'ANALYZE',
        packet: packet,
        model: model,
        endpoint: 'http://127.0.0.1:11434'
    }));
}

// --------------------------------------------------------------------------
// Security Alerts & Intrusion Ingestion
// --------------------------------------------------------------------------
function handleAlertHistory(list) {
    if (list.length === 0) return;
    elements.alertsPlaceholder.classList.add('hidden');

    state.alertsList = list;
    state.alertCounts = { critical: 0, high: 0, medium: 0, low: 0 };

    const reversed = [...list].reverse();
    reversed.forEach(alert => {
        addAlertToFeed(alert, false);
    });
    updateAlertCounters();
}

function handleNewAlerts(list) {
    if (list.length === 0) return;
    elements.alertsPlaceholder.classList.add('hidden');

    list.forEach(alert => {
        state.alertsList.unshift(alert);
        addAlertToFeed(alert, true);
        
        if (state.alertsList.length > 100) {
            state.alertsList.pop();
        }
    });
    updateAlertCounters();
}

function addAlertToFeed(alert, playSound) {
    if (state.alertCounts.hasOwnProperty(alert.severity)) {
        state.alertCounts[alert.severity]++;
    }

    const card = document.createElement('div');
    card.id = `alert-card-${alert.id}`;
    card.className = `ai-feed-card severity-${alert.severity}`;
    card.style.borderLeftWidth = '5px';
    card.style.background = 'rgba(255,255,255,0.015)';

    const timeStr = new Date(alert.timestamp).toLocaleTimeString();
    const protoClass = getProtoClass(alert.packet.proto);

    card.innerHTML = `
        <div class="ai-card-meta">
            <div class="ai-card-badge-group">
                <span class="proto-tag ${protoClass}">${alert.packet.proto}</span>
                <span style="font-size: 11px; text-transform: uppercase; font-weight: 700; color: ${getSeverityColor(alert.severity)}">
                    ${alert.severity.toUpperCase()} ALERT
                </span>
            </div>
            <div style="font-size: 11.5px; color: var(--text-secondary); display: flex; gap: 10px;">
                <span>Packet #${alert.packet.num}</span>
                <span>Time: ${timeStr}</span>
            </div>
            <div style="width: 100%; margin-top: 6px; font-size: 13.5px; font-weight: 600; color: var(--text-primary);">
                ${alert.type}
            </div>
            <p style="width: 100%; margin-top: 4px; font-size: 13px; line-height: 1.5; color: var(--text-secondary);">
                ${alert.description}
            </p>
            <div class="jetbrains" style="width: 100%; font-size: 11px; margin-top: 6px; color: var(--text-secondary); display: flex; justify-content: space-between; border-top: 1px dashed rgba(255,255,255,0.03); padding-top: 6px;">
                <span>Src: <strong>${alert.packet.src}</strong></span>
                <span>→</span>
                <span>Dst: <strong>${alert.packet.dst}</strong></span>
            </div>
            <div class="info-cell" style="width: 100%; font-size: 11.5px; margin-top: 4px; padding: 4px 8px; background: rgba(0,0,0,0.15); border-radius: 4px; color: var(--text-muted);">
                ${escapeHtml(alert.packet.info)}
            </div>
        </div>
        <div class="ai-mitigation-wrapper" style="margin-top: 8px;">
            <button class="control-btn ai-btn mitigate-btn" style="padding: 6px 12px; font-size: 11.5px; gap: 5px;">
                <i data-lucide="sparkles" style="width: 12px; height: 12px;"></i> Ask AI to Mitigate
            </button>
            <div class="ai-response-box hidden" style="margin-top: 10px; max-height: 250px;">
                <div class="ai-loading">
                    <i data-lucide="loader-2" class="spin-icon"></i>
                    <span>Consulting local AI Analyst...</span>
                </div>
                <div class="ai-card-text" style="display: none;"></div>
            </div>
        </div>
    `;

    elements.alertsFeedViewport.insertBefore(card, elements.alertsFeedViewport.firstChild);
    lucide.createIcons();

    const btn = card.querySelector('.mitigate-btn');
    btn.addEventListener('click', () => {
        askAiForAlertMitigation(alert, card);
    });

    if (playSound) {
        playAlertChime(alert.severity);
    }
}

function askAiForAlertMitigation(alert, cardElement) {
    if (!ws || ws.readyState !== WebSocket.OPEN || state.currentAiTarget) return;

    const box = cardElement.querySelector('.ai-response-box');
    const loader = cardElement.querySelector('.ai-loading');
    const textBox = cardElement.querySelector('.ai-card-text');
    const btn = cardElement.querySelector('.mitigate-btn');

    box.classList.remove('hidden');
    loader.style.display = 'flex';
    textBox.style.display = 'none';
    textBox.textContent = '';
    textBox.classList.remove('error');
    btn.disabled = true;

    state.currentGeneratingAlertId = cardElement.id;
    state.currentAiTarget = 'alerts';
    state.accumulatedText = '';

    const model = elements.mitigationModelSelect.value || 'llama3';

    // Tailor the packet copy for security remediation steps
    const packetCopy = { ...alert.packet };
    packetCopy.info = `[ALERT Vector: ${alert.type}] ${packetCopy.info}. Detail how to structurally fix and block this threat.`;

    ws.send(JSON.stringify({
        type: 'ANALYZE',
        packet: packetCopy,
        model: model,
        endpoint: 'http://127.0.0.1:11434'
    }));
}

// --------------------------------------------------------------------------
// Ollama Models Discovery
// --------------------------------------------------------------------------
function queryOllamaModels() {
    if (!ws || ws.readyState !== WebSocket.OPEN) return;
    
    if (elements.ollamaStatusBadge) {
        elements.ollamaStatusBadge.className = 'field-val jetbrains checking';
        elements.ollamaStatusText.textContent = 'Querying Models...';
        elements.ollamaStatusBadge.style.color = '#8e9bb5';
    }
    
    ws.send(JSON.stringify({
        type: 'GET_OLLAMA_MODELS',
        endpoint: 'http://127.0.0.1:11434'
    }));
}

function populateOllamaModels(list, error) {
    // Populate dropdowns
    elements.inspectorAiModelSelect.innerHTML = '';
    elements.aiModelSelect.innerHTML = '';
    elements.mitigationModelSelect.innerHTML = '';

    if (error || list.length === 0) {
        if (elements.ollamaStatusBadge) {
            elements.ollamaStatusBadge.className = 'field-val jetbrains error';
            elements.ollamaStatusText.textContent = error || 'No Models Found';
            elements.ollamaStatusBadge.querySelector('.status-dot').style.backgroundColor = 'var(--accent-red)';
        }

        const fallbackOpt = '<option value="">Offline</option>';
        elements.inspectorAiModelSelect.innerHTML = fallbackOpt;
        elements.aiModelSelect.innerHTML = fallbackOpt;
        elements.mitigationModelSelect.innerHTML = fallbackOpt;
        return;
    }

    // Ollama Online
    if (elements.ollamaStatusBadge) {
        elements.ollamaStatusBadge.className = 'field-val jetbrains connected';
        elements.ollamaStatusText.textContent = 'Ollama Online';
        elements.ollamaStatusBadge.style.color = 'var(--accent-green)';
        elements.ollamaStatusBadge.querySelector('.status-dot').style.backgroundColor = 'var(--accent-green)';
    }

    list.forEach(modelName => {
        const option = document.createElement('option');
        option.value = modelName;
        option.textContent = modelName;
        
        elements.inspectorAiModelSelect.appendChild(option.cloneNode(true));
        elements.aiModelSelect.appendChild(option.cloneNode(true));
        elements.mitigationModelSelect.appendChild(option.cloneNode(true));
    });

    // Handle Selected States
    if (state.selectedModel && list.includes(state.selectedModel)) {
        elements.aiModelSelect.value = state.selectedModel;
    } else {
        state.selectedModel = list[0];
        localStorage.setItem('aethersniff_ai_model', list[0]);
    }

    if (state.mitigationModel && list.includes(state.mitigationModel)) {
        elements.mitigationModelSelect.value = state.mitigationModel;
    } else {
        state.mitigationModel = list[0];
        localStorage.setItem('aethersniff_mitigation_model', list[0]);
    }
}

// --------------------------------------------------------------------------
// Unified AI Stream Chunk & State Handlers
// --------------------------------------------------------------------------
function handleAiChunk(chunk) {
    if (!state.currentAiTarget) return;

    state.accumulatedText += chunk;

    if (state.currentAiTarget === 'inspector') {
        elements.aiLoading.classList.add('hidden');
        elements.aiTextOutput.innerHTML = formatMarkdown(state.accumulatedText);
        elements.aiResponseBox.scrollTop = elements.aiResponseBox.scrollHeight;
    } 
    else if (state.currentAiTarget === 'analyst') {
        const card = document.getElementById(state.currentGeneratingCardId);
        if (card) {
            const loader = card.querySelector('.ai-loading');
            const textBox = card.querySelector('.ai-card-text');
            if (loader && !loader.classList.contains('hidden')) {
                loader.style.display = 'none';
                loader.classList.add('hidden');
                textBox.style.display = 'block';
            }
            textBox.innerHTML = formatMarkdown(state.accumulatedText);
        }
    } 
    else if (state.currentAiTarget === 'alerts') {
        const card = document.getElementById(state.currentGeneratingAlertId);
        if (card) {
            const loader = card.querySelector('.ai-loading');
            const textBox = card.querySelector('.ai-card-text');
            if (loader && !loader.classList.contains('hidden')) {
                loader.style.display = 'none';
                loader.classList.add('hidden');
                textBox.style.display = 'block';
            }
            textBox.innerHTML = formatMarkdown(state.accumulatedText);
            const responseBox = card.querySelector('.ai-response-box');
            responseBox.scrollTop = responseBox.scrollHeight;
        }
    }
}

function handleAiDone() {
    if (state.currentAiTarget === 'inspector') {
        elements.aiLoading.classList.add('hidden');
        elements.aiAnalyzeBtn.disabled = false;
    } 
    else if (state.currentAiTarget === 'analyst') {
        const card = document.getElementById(state.currentGeneratingCardId);
        if (card) {
            const severityClass = detectSeverity(state.accumulatedText);
            card.className = `ai-feed-card ${severityClass}`;
            
            if (severityClass !== 'severity-benign') {
                const badgeGroup = card.querySelector('.ai-card-badge-group');
                const alertTag = document.createElement('span');
                alertTag.className = 'proto-tag';
                alertTag.style.background = severityClass === 'severity-anomaly' ? 'rgba(255, 82, 82, 0.15)' : 'rgba(255, 123, 0, 0.15)';
                alertTag.style.color = severityClass === 'severity-anomaly' ? 'var(--accent-red)' : 'var(--accent-orange)';
                alertTag.style.borderColor = severityClass === 'severity-anomaly' ? 'rgba(255, 82, 82, 0.25)' : 'rgba(255, 123, 0, 0.25)';
                alertTag.style.textTransform = 'uppercase';
                alertTag.style.fontWeight = 'bold';
                alertTag.style.fontSize = '10px';
                alertTag.textContent = severityClass === 'severity-anomaly' ? 'ANOMALY DETECTED' : 'WARNING / SUSPICIOUS';
                badgeGroup.appendChild(alertTag);
            }
        }
        elements.aiStatusDesc.textContent = 'Monitoring Traffic...';
        state.currentGeneratingCardId = null;
    } 
    else if (state.currentAiTarget === 'alerts') {
        const card = document.getElementById(state.currentGeneratingAlertId);
        if (card) {
            const btn = card.querySelector('.mitigate-btn');
            if (btn) btn.disabled = false;
        }
        state.currentGeneratingAlertId = null;
    }

    state.currentAiTarget = null;
    state.accumulatedText = '';
}

function handleAiError(errText) {
    if (state.currentAiTarget === 'inspector') {
        elements.aiLoading.classList.add('hidden');
        elements.aiTextOutput.innerHTML = escapeHtml(errText);
        elements.aiTextOutput.classList.add('error');
        elements.aiAnalyzeBtn.disabled = false;
    } 
    else if (state.currentAiTarget === 'analyst') {
        const card = document.getElementById(state.currentGeneratingCardId);
        if (card) {
            const loader = card.querySelector('.ai-loading');
            const textBox = card.querySelector('.ai-card-text');
            if (loader) loader.style.display = 'none';
            textBox.style.display = 'block';
            textBox.textContent = errText;
            textBox.className = 'ai-card-text error';
        }
        elements.aiStatusDesc.textContent = 'Analyst Error';
        state.currentGeneratingCardId = null;
    } 
    else if (state.currentAiTarget === 'alerts') {
        const card = document.getElementById(state.currentGeneratingAlertId);
        if (card) {
            const loader = card.querySelector('.ai-loading');
            const textBox = card.querySelector('.ai-card-text');
            const btn = card.querySelector('.mitigate-btn');
            if (loader) loader.style.display = 'none';
            textBox.style.display = 'block';
            textBox.innerHTML = escapeHtml(errText);
            textBox.classList.add('error');
            if (btn) btn.disabled = false;
        }
        state.currentGeneratingAlertId = null;
    }

    state.currentAiTarget = null;
    state.accumulatedText = '';
}

// --------------------------------------------------------------------------
// Packet Inspector Click Handler
// --------------------------------------------------------------------------
elements.aiAnalyzeBtn.addEventListener('click', () => {
    if (!state.selectedPacket || !ws || ws.readyState !== WebSocket.OPEN || state.currentAiTarget) return;

    elements.aiResponseBox.classList.remove('hidden');
    elements.aiLoading.classList.remove('hidden');
    elements.aiTextOutput.innerHTML = '';
    elements.aiTextOutput.classList.remove('error');
    elements.aiAnalyzeBtn.disabled = true;

    state.currentAiTarget = 'inspector';
    state.accumulatedText = '';

    const model = elements.inspectorAiModelSelect.value || 'llama3';
    
    ws.send(JSON.stringify({
        type: 'ANALYZE',
        packet: state.selectedPacket,
        model: model,
        endpoint: 'http://127.0.0.1:11434'
    }));
});

// --------------------------------------------------------------------------
// DOM Dashboard Cleaning & Resets
// --------------------------------------------------------------------------
function clearDashboardData() {
    state.packets = [];
    state.totalPackets = 0;
    state.totalVolume = 0;
    state.activeProtocols.clear();
    state.protocolCounts = {};
    state.bytesThisSecond = 0;
    state.packetsThisSecond = 0;
    state.selectedPacket = null;

    elements.metricTotalPackets.textContent = '0';
    elements.metricTotalVolume.textContent = '0 B';
    elements.metricBandwidth.textContent = '0 B/s';
    elements.metricProtocolsCount.textContent = '0';

    elements.packetTableBody.innerHTML = '';
    elements.inspectorPlaceholder.classList.remove('hidden');
    elements.inspectorDetails.classList.add('hidden');

    trafficChart.data.labels = [];
    trafficChart.data.datasets[0].data = [];
    trafficChart.update();

    updateProtocolChart();
}

elements.clearBtn.addEventListener('click', clearDashboardData);

// Table Filter
elements.tableSearch.addEventListener('input', (e) => {
    const val = e.target.value.toLowerCase().trim();
    const rows = elements.packetTableBody.getElementsByTagName('tr');

    for (let row of rows) {
        const text = row.textContent.toLowerCase();
        row.style.display = text.includes(val) ? '' : 'none';
    }
});

// --------------------------------------------------------------------------
// Analyst Page User Controls
// --------------------------------------------------------------------------
if (elements.aiAutoToggle) {
    elements.aiAutoToggle.addEventListener('change', (e) => {
        state.autoAnalyze = e.target.checked;
        localStorage.setItem('aethersniff_auto_analyze', state.autoAnalyze);
        elements.aiStatusDesc.textContent = state.autoAnalyze ? 'Monitoring Traffic...' : 'Analyst Standby';
    });
}

if (elements.aiModelSelect) {
    elements.aiModelSelect.addEventListener('change', (e) => {
        state.selectedModel = e.target.value;
        localStorage.setItem('aethersniff_ai_model', state.selectedModel);
    });
}

if (elements.refreshModelsLink) {
    elements.refreshModelsLink.addEventListener('click', (e) => {
        e.preventDefault();
        queryOllamaModels();
    });
}

if (elements.aiFilterProtocols) {
    elements.aiFilterProtocols.addEventListener('input', (e) => {
        state.protocolsFilter = e.target.value;
        localStorage.setItem('aethersniff_protocols_filter', state.protocolsFilter);
    });
}

if (elements.aiRateSlider) {
    elements.aiRateSlider.addEventListener('input', (e) => {
        state.rateLimitSeconds = parseInt(e.target.value);
        elements.rateLimitVal.textContent = `${state.rateLimitSeconds}s`;
        localStorage.setItem('aethersniff_rate_limit', state.rateLimitSeconds);
    });
}

if (elements.clearFeedBtn) {
    elements.clearFeedBtn.addEventListener('click', () => {
        elements.aiFeedViewport.innerHTML = '';
        elements.aiFeedViewport.appendChild(elements.aiFeedPlaceholder);
        elements.aiFeedPlaceholder.classList.remove('hidden');
        elements.aiStatusDesc.textContent = 'Feed Cleared';
    });
}

// --------------------------------------------------------------------------
// Alerts Page User Controls
// --------------------------------------------------------------------------
if (elements.clearAlertsBtn) {
    elements.clearAlertsBtn.addEventListener('click', () => {
        state.alertsList = [];
        state.alertCounts = { critical: 0, high: 0, medium: 0, low: 0 };
        updateAlertCounters();
        elements.alertsFeedViewport.innerHTML = '';
        elements.alertsFeedViewport.appendChild(elements.alertsPlaceholder);
        elements.alertsPlaceholder.classList.remove('hidden');
    });
}

if (elements.toggleSoundBtn) {
    elements.toggleSoundBtn.addEventListener('click', () => {
        state.soundEnabled = !state.soundEnabled;
        localStorage.setItem('aethersniff_sound_alerts', state.soundEnabled);
        updateSoundButtonText();
    });
}

if (elements.mitigationModelSelect) {
    elements.mitigationModelSelect.addEventListener('change', (e) => {
        state.mitigationModel = e.target.value;
        localStorage.setItem('aethersniff_mitigation_model', state.mitigationModel);
    });
}

function updateSoundButtonText() {
    if (!elements.toggleSoundBtn) return;
    if (state.soundEnabled) {
        elements.toggleSoundBtn.innerHTML = '<i data-lucide="volume-2"></i> Audio Alerts: On';
    } else {
        elements.toggleSoundBtn.innerHTML = '<i data-lucide="volume-x"></i> Audio Alerts: Off';
    }
    lucide.createIcons();
}

function updateAlertCounters() {
    if (!elements.countCritical) return;
    elements.countCritical.textContent = state.alertCounts.critical;
    elements.countHigh.textContent = state.alertCounts.high;
    elements.countMedium.textContent = state.alertCounts.medium;
    elements.countLow.textContent = state.alertCounts.low;
}

// --------------------------------------------------------------------------
// Web Audio Alarm Chimes
// --------------------------------------------------------------------------
function playAlertChime(severity) {
    if (!state.soundEnabled) return;
    try {
        const ctx = new (window.AudioContext || window.webkitAudioContext)();
        const osc = ctx.createOscillator();
        const gain = ctx.createGain();

        osc.type = 'sine';

        if (severity === 'critical') {
            osc.frequency.setValueAtTime(650, ctx.currentTime);
            osc.frequency.exponentialRampToValueAtTime(320, ctx.currentTime + 0.3);
        } else if (severity === 'high') {
            osc.frequency.setValueAtTime(520, ctx.currentTime);
            osc.frequency.exponentialRampToValueAtTime(380, ctx.currentTime + 0.22);
        } else {
            osc.frequency.setValueAtTime(420, ctx.currentTime);
            osc.frequency.exponentialRampToValueAtTime(350, ctx.currentTime + 0.15);
        }

        gain.gain.setValueAtTime(0.08, ctx.currentTime);
        gain.gain.linearRampToValueAtTime(0.001, ctx.currentTime + 0.35);

        osc.connect(gain);
        gain.connect(ctx.destination);
        osc.start();
        osc.stop(ctx.currentTime + 0.4);
    } catch (e) {
        console.warn('Audio play failed:', e);
    }
}

// --------------------------------------------------------------------------
// Traffic Charts Configuration
// --------------------------------------------------------------------------
const lineCtx = elements.trafficLineChart.getContext('2d');
const trafficChart = new Chart(lineCtx, {
    type: 'line',
    data: {
        labels: [],
        datasets: [{
            label: 'Packets / sec',
            data: [],
            borderColor: '#0088ff',
            backgroundColor: 'rgba(0, 136, 255, 0.05)',
            borderWidth: 2,
            tension: 0.35,
            fill: true,
            pointRadius: 0
        }]
    },
    options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: {
            legend: { display: false }
        },
        scales: {
            x: {
                grid: { display: false },
                ticks: { display: false }
            },
            y: {
                grid: { color: 'rgba(255,255,255,0.04)' },
                ticks: { color: '#8e9bb5', font: { family: 'Outfit', size: 10 } }
            }
        }
    }
});

const doughnutCtx = elements.protocolDoughnutChart.getContext('2d');
const protocolChart = new Chart(doughnutCtx, {
    type: 'doughnut',
    data: {
        labels: [],
        datasets: [{
            data: [],
            backgroundColor: ['#0088ff', '#00e676', '#ae00ff', '#ff7b00', '#ff3366', '#8e9bb5'],
            borderWidth: 0
        }]
    },
    options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: {
            legend: {
                position: 'right',
                labels: { color: '#f1f3f9', font: { family: 'Outfit', size: 11 } }
            }
        }
    }
});

// Periodical Bandwidth Updates & Chart Feeds
setInterval(() => {
    elements.metricBandwidth.textContent = `${formatBytes(state.bytesThisSecond)}/s`;
    
    const now = new Date().toLocaleTimeString();
    trafficChart.data.labels.push(now);
    trafficChart.data.datasets[0].data.push(state.packetsThisSecond);

    if (trafficChart.data.labels.length > 20) {
        trafficChart.data.labels.shift();
        trafficChart.data.datasets[0].data.shift();
    }
    trafficChart.update('none');

    state.bytesThisSecond = 0;
    state.packetsThisSecond = 0;

    updateProtocolChart();
}, 1000);

function updateProtocolChart() {
    const sortedProtos = Object.entries(state.protocolCounts).sort((a, b) => b[1] - a[1]);
    const top5 = sortedProtos.slice(0, 5);
    const otherCount = sortedProtos.slice(5).reduce((sum, entry) => sum + entry[1], 0);

    const labels = top5.map(entry => entry[0]);
    const data = top5.map(entry => entry[1]);

    if (otherCount > 0) {
        labels.push('OTHER');
        data.push(otherCount);
    }

    protocolChart.data.labels = labels;
    protocolChart.data.datasets[0].data = data;
    protocolChart.update();
}

// Chart toggles
elements.btnChartVolume.addEventListener('click', () => {
    elements.btnChartVolume.classList.add('active');
    elements.btnChartProto.classList.remove('active');
    elements.trafficLineChart.classList.remove('hidden');
    elements.protocolDoughnutChart.classList.add('hidden');
});

elements.btnChartProto.addEventListener('click', () => {
    elements.btnChartProto.classList.add('active');
    elements.btnChartVolume.classList.remove('active');
    elements.protocolDoughnutChart.classList.remove('hidden');
    elements.trafficLineChart.classList.add('hidden');
    updateProtocolChart();
});

// --------------------------------------------------------------------------
// Helpers
// --------------------------------------------------------------------------
function getProtoClass(proto) {
    if (!proto) return 'proto-other';
    const p = proto.toLowerCase();
    if (p.includes('tcp')) return 'proto-tcp';
    if (p.includes('udp')) return 'proto-udp';
    if (p.includes('tls') || p.includes('ssl')) return 'proto-tls';
    if (p.includes('dns')) return 'proto-dns';
    if (p.includes('http')) return 'proto-http';
    if (p.includes('arp')) return 'proto-arp';
    return 'proto-other';
}

function formatBytes(bytes) {
    if (bytes === 0) return '0 B';
    const k = 1024;
    const sizes = ['B', 'KB', 'MB', 'GB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
}

function escapeHtml(unsafe) {
    if (!unsafe) return '';
    return unsafe
         .replace(/&/g, "&amp;")
         .replace(/</g, "&lt;")
         .replace(/>/g, "&gt;")
         .replace(/"/g, "&quot;")
         .replace(/'/g, "&#039;");
}

function detectSeverity(text) {
    const lower = text.toLowerCase();
    const isAnomaly = lower.includes('anomaly') || lower.includes('exploit') || lower.includes('malicious') || lower.includes('attack') || lower.includes('critical') || lower.includes('danger');
    const isSuspicious = lower.includes('suspicious') || lower.includes('unusual') || lower.includes('warning') || lower.includes('risk: high') || lower.includes('risk: medium') || lower.includes('concern');
    
    if (isAnomaly) return 'severity-anomaly';
    if (isSuspicious) return 'severity-suspicious';
    return 'severity-benign';
}

function getSeverityColor(sev) {
    switch (sev) {
        case 'critical': return 'var(--accent-red)';
        case 'high': return 'var(--accent-orange)';
        case 'medium': return 'var(--accent-yellow)';
        default: return '#0088ff';
    }
}

function formatMarkdown(text) {
    let escaped = escapeHtml(text);
    return escaped
        .replace(/\*\*(.*?)\*\*/g, '<strong>$1</strong>')
        .replace(/\*(.*?)\*/g, '<em>$1</em>')
        .replace(/`([^`]+)`/g, '<code class="jetbrains" style="background: rgba(0,0,0,0.4); padding: 2px 4px; border-radius: 4px; border: 1px solid rgba(255,255,255,0.05);">$1</code>')
        .replace(/\n\n/g, '<br><br>')
        .replace(/\n- (.*?)/g, '<br>• $1')
        .replace(/\n\* (.*?)/g, '<br>• $1');
}

// Start WebSocket Connection
connectWebSocket();
