const fs = require('fs');
const path = require('path');
const express = require('express');
const http = require('http');
const WebSocket = require('ws');
const { exec, spawn } = require('child_process');
const SecurityEngine = require('./security_engine');

const app = express();
const server = http.createServer(app);
const wss = new WebSocket.Server({ server });

const LOG_PATH = path.join(__dirname, 'stream_log.json');
const PORT = 3000;

// Capture State
let tsharkProcess = null;
let currentInterface = null;
let interfacesList = [];
let alertHistory = []; // Memory buffer for the latest security alerts
const securityEngine = new SecurityEngine();
if (!fs.existsSync(LOG_PATH)) {
    fs.writeFileSync(LOG_PATH, '');
}

// Serve frontend static files
app.use(express.static(path.join(__dirname, '../frontend')));

// --------------------------------------------------------------------------
// 1. TShark Interface Querying
// --------------------------------------------------------------------------
function loadInterfaces() {
    exec('"C:\\Program Files\\Wireshark\\tshark.exe" -D', (err, stdout, stderr) => {
        if (err) {
            console.error('Failed to query interfaces:', err);
            return;
        }
        const lines = stdout.split('\n');
        interfacesList = lines
            .map(line => {
                const cleanLine = line.replace(/\r/g, '').trim();
                const match = cleanLine.match(/^(\d+)\.\s+(.+)$/);
                if (match) {
                    return { id: match[1], name: match[2] };
                }
                return null;
            })
            .filter(item => item !== null);
        console.log(`Loaded ${interfacesList.length} interfaces.`);
        
        // Broadcast interfaces to any currently connected clients
        broadcast({ type: 'INTERFACES', list: interfacesList });
    });
}

// Initial load
loadInterfaces();

// --------------------------------------------------------------------------
// 2. Active Log Tailing (for Wireshark GUI Capture via Lua Plugin)
// --------------------------------------------------------------------------
let lastSize = fs.statSync(LOG_PATH).size;

function readNewLines() {
    fs.stat(LOG_PATH, (err, stats) => {
        if (err) return;
        
        // Handle file truncation (e.g. Wireshark restarts capture and clears the file)
        if (stats.size < lastSize) {
            lastSize = stats.size;
            broadcast({ type: 'RESET' });
            return;
        }

        if (stats.size > lastSize) {
            const stream = fs.createReadStream(LOG_PATH, {
                start: lastSize,
                end: stats.size - 1,
                encoding: 'utf8'
            });

            let buffer = '';
            stream.on('data', chunk => {
                buffer += chunk;
            });

            stream.on('end', () => {
                const lines = buffer.split('\n');
                lines.forEach(line => {
                    if (line.trim()) {
                        try {
                            const packet = JSON.parse(line);
                            broadcast({ type: 'PACKET', data: packet });
                        } catch (e) {
                            // Catch JSON parse errors from partially written lines
                        }
                    }
                });
            });

            lastSize = stats.size;
        }
    });
}

// Watch file for modifications
fs.watch(LOG_PATH, (eventType) => {
    if (eventType === 'change' && !tsharkProcess) {
        // Only tail log file if we are NOT running a background tshark capture
        readNewLines();
    }
});

// --------------------------------------------------------------------------
// 3. Web Capture Control (Start / Stop)
// --------------------------------------------------------------------------
function startCapture(interfaceId) {
    if (tsharkProcess) return;

    console.log(`Starting packet capture on interface: ${interfaceId}`);
    currentInterface = interfaceId;
    broadcast({ type: 'RESET' });

    const pcapPath = path.join(__dirname, 'temp_capture.pcap');
    if (fs.existsSync(pcapPath)) {
        try {
            fs.unlinkSync(pcapPath);
        } catch (e) {
            console.error('Failed to delete old pcap:', e.message);
        }
    }

    tsharkProcess = spawn('C:\\Program Files\\Wireshark\\tshark.exe', [
        '-i', interfaceId,
        '-l',
        '-w', pcapPath,
        '-P',
        '-T', 'fields',
        '-e', 'frame.number',
        '-e', 'frame.time_relative',
        '-e', '_ws.col.Source',
        '-e', '_ws.col.Destination',
        '-e', '_ws.col.Protocol',
        '-e', 'frame.len',
        '-e', 'tcp.dstport',
        '-e', 'udp.dstport',
        '-e', 'tcp.flags',
        '-e', 'arp.opcode',
        '-e', 'arp.src.proto_ipv4',
        '-e', 'arp.src.hw_mac',
        '-e', '_ws.col.Info'
    ]);

    let stdoutBuffer = '';
    tsharkProcess.stdout.on('data', (data) => {
        stdoutBuffer += data.toString();
        let lines = stdoutBuffer.split('\n');
        stdoutBuffer = lines.pop(); // Save partial line for next chunk

        lines.forEach(line => {
            if (!line.trim()) return;
            if (line.includes('Capturing on') || line.includes('packets captured')) return;

            const parts = line.split('\t');
            if (parts.length >= 13) {
                const packet = {
                    num: parseInt(parts[0]),
                    time: parseFloat(parts[1]) || 0,
                    src: parts[2] || '',
                    dst: parts[3] || '',
                    proto: parts[4] || '',
                    len: parseInt(parts[5]) || 0,
                    dstPort: parts[6] || parts[7] || null,
                    tcpFlags: parts[8] || null,
                    arpOpcode: parts[9] || null,
                    arpSrcIp: parts[10] || null,
                    arpSrcMac: parts[11] || null,
                    info: parts.slice(12).join('\t').trim()
                };

                // Broadcast packet to dashboard
                broadcast({ type: 'PACKET', data: packet });

                // Analyze packet for security alerts
                const newAlerts = securityEngine.analyzePacket(packet);
                if (newAlerts && newAlerts.length > 0) {
                    newAlerts.forEach(alert => {
                        alertHistory.unshift(alert);
                        if (alertHistory.length > 100) {
                            alertHistory.pop();
                        }
                    });
                    broadcast({ type: 'ALERTS', list: newAlerts });
                }
            }
        });
    });

    tsharkProcess.stderr.on('data', (data) => {
        // Tshark logs status messages to stderr
        console.log(`[TShark Status] ${data.toString().trim()}`);
    });

    tsharkProcess.on('close', (code) => {
        console.log(`TShark capture process exited with code ${code}`);
        tsharkProcess = null;
        currentInterface = null;
        broadcast({ type: 'STATUS', capturing: false });
    });

    broadcast({ type: 'STATUS', capturing: true, interface: interfaceId });
}

function stopCapture() {
    if (!tsharkProcess) return;

    console.log('Stopping active packet capture...');
    
    // Terminate the process tree on Windows
    try {
        exec(`taskkill /pid ${tsharkProcess.pid} /f /t`, (err) => {
            if (err) {
                tsharkProcess.kill();
            }
            tsharkProcess = null;
            currentInterface = null;
            broadcast({ type: 'STATUS', capturing: false });
        });
    } catch (e) {
        tsharkProcess.kill();
        tsharkProcess = null;
        currentInterface = null;
        broadcast({ type: 'STATUS', capturing: false });
    }
}

// Helper to broadcast JSON messages to all WebSocket clients
function broadcast(data) {
    const jsonStr = JSON.stringify(data);
    wss.clients.forEach(client => {
        if (client.readyState === WebSocket.OPEN) {
            client.send(jsonStr);
        }
    });
}

// Stream analysis request to local Ollama server
async function analyzePacketWithOllama(ws, packet, model = 'llama3', endpoint = 'http://127.0.0.1:11434') {
    const sendToClient = (data) => {
        try {
            if (ws && ws.readyState === 1) { // WebSocket.OPEN is 1
                ws.send(JSON.stringify(data));
            }
        } catch (e) {
            console.error('WebSocket send failed:', e.message);
        }
    };

    const prompt = `You are a network security analyst. Analyze the following packet and explain:
1. What protocol/operation is happening here?
2. Are there any potential security risks, anomalies, or concerns?
3. A concise summary of findings.

Packet Details:
- Number: ${packet.num}
- Time: ${packet.time}s
- Source IP: ${packet.src}
- Destination IP: ${packet.dst}
- Protocol: ${packet.proto}
- Length: ${packet.len} bytes
- Info: ${packet.info}

Format your response cleanly in Markdown. Keep it concise, actionable, and straight to the point.`;

    console.log(`Requesting Ollama analysis using model: ${model}`);

    try {
        const response = await fetch(`${endpoint}/api/generate`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ model, prompt, stream: true })
        });

        if (!response.ok) {
            let detail = '';
            try {
                const errData = await response.json();
                detail = errData.error || '';
            } catch (e) {
                try {
                    detail = await response.text();
                } catch (t_err) {}
            }
            const errText = `Ollama API error: status ${response.status}${detail ? ` (${detail})` : ''}. Verify that you have pulled the "${model}" model (e.g. running 'ollama pull ${model}').`;
            sendToClient({ type: 'AI_ERROR', error: errText });
            return;
        }

        const { TextDecoder } = require('util');
        const decoder = new TextDecoder();
        let buffer = '';

        for await (const chunk of response.body) {
            buffer += decoder.decode(chunk, { stream: true });
            let lines = buffer.split('\n');
            buffer = lines.pop(); // Save partial line for next iteration

            for (const line of lines) {
                if (line.trim()) {
                    try {
                        const parsed = JSON.parse(line);
                        if (parsed.response) {
                            sendToClient({ type: 'AI_CHUNK', chunk: parsed.response });
                        }
                        if (parsed.done) {
                            sendToClient({ type: 'AI_DONE' });
                        }
                    } catch (e) {
                        // Ignore parse errors from partial chunks
                    }
                }
            }
        }
    } catch (err) {
        console.error('Ollama integration error:', err);
        const errMsg = `Could not connect to Ollama. Make sure the Ollama server is running at ${endpoint} (try running 'ollama serve' or open the Ollama app).`;
        sendToClient({ type: 'AI_ERROR', error: errMsg });
    }
}

// Query local Ollama server tags to fetch installed models
async function getOllamaModels(ws, endpoint = 'http://127.0.0.1:11434') {
    try {
        const response = await fetch(`${endpoint}/api/tags`);
        if (response.ok) {
            const data = await response.json();
            const models = data.models ? data.models.map(m => m.name) : [];
            ws.send(JSON.stringify({ type: 'OLLAMA_MODELS', list: models }));
        } else {
            ws.send(JSON.stringify({ type: 'OLLAMA_MODELS', list: [], error: `Ollama status: ${response.status}` }));
        }
    } catch (err) {
        ws.send(JSON.stringify({ type: 'OLLAMA_MODELS', list: [], error: 'Ollama offline' }));
    }
}



// --------------------------------------------------------------------------
// 4. WebSocket Client Handling
// --------------------------------------------------------------------------
wss.on('connection', (ws) => {
    console.log('Web Dashboard client connected.');
    
    // 1. Send connection greeting
    ws.send(JSON.stringify({ type: 'SYSTEM', message: 'Connected to Wireshark Bridge Server' }));
    
    // 2. Send current capturing status
    ws.send(JSON.stringify({ 
        type: 'STATUS', 
        capturing: tsharkProcess !== null, 
        interface: currentInterface 
    }));

    // 3. Send current available interfaces
    ws.send(JSON.stringify({ type: 'INTERFACES', list: interfacesList }));

    // 4. Send historical security alerts
    ws.send(JSON.stringify({ type: 'ALERT_HISTORY', list: alertHistory }));

    // Handle incoming actions from frontend UI
    ws.on('message', (message) => {
        try {
            const action = JSON.parse(message);
            console.log(`[WebSocket] Received Action: ${action.type}`, action.num ? `for packet #${action.num}` : '');
            if (action.type === 'START') {
                startCapture(action.interface);
            } else if (action.type === 'STOP') {
                stopCapture();
            } else if (action.type === 'ANALYZE') {
                analyzePacketWithOllama(ws, action.packet, action.model, action.endpoint);
        } else if (action.type === 'GET_OLLAMA_MODELS') {
                getOllamaModels(ws, action.endpoint);
            } else if (action.type === 'GET_PACKET_DETAILS') {
                getPacketDetails(ws, action.num);
            }
        } catch (e) {
            console.error('Invalid message received:', e);
        }
    });
});

function getPacketDetails(ws, packetNum) {
    const pcapPath = path.join(__dirname, 'temp_capture.pcap');
    if (!fs.existsSync(pcapPath)) {
        ws.send(JSON.stringify({ type: 'PACKET_DETAILS', num: packetNum, error: 'No active pcap capture' }));
        return;
    }

    const cmd = `"C:\\Program Files\\Wireshark\\tshark.exe" -r "${pcapPath}" -Y "frame.number == ${packetNum}" -V`;
    exec(cmd, { maxBuffer: 1024 * 1024 * 4 }, (err, stdout, stderr) => {
        if (err) {
            console.error(`Failed to fetch packet details for #${packetNum}:`, err);
            ws.send(JSON.stringify({ type: 'PACKET_DETAILS', num: packetNum, error: err.message }));
            return;
        }
        ws.send(JSON.stringify({ type: 'PACKET_DETAILS', num: packetNum, details: stdout }));
    });
}

// Clean up processes on exit
process.on('SIGTERM', () => {
    stopCapture();
    process.exit(0);
});
process.on('SIGINT', () => {
    stopCapture();
    process.exit(0);
});

server.listen(PORT, () => {
    console.log(`=========================================================`);
    console.log(` Wireshark Web Stream Bridge Running successfully!`);
    console.log(` Web Dashboard: http://localhost:${PORT}`);
    console.log(` Listening for control actions and GUI file logs`);
    console.log(`=========================================================`);
});
