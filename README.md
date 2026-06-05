# AetherSniff 🚀
### Real-Time Web-Based Wireshark Analysis & Stateful AI Threat Analyst

AetherSniff is a state-of-the-art Single Page Application (SPA) dashboard that bridges raw network telemetry with stateful threat intelligence and local AI assistance. It provides a real-time visual interface for packet captures, automatically detects intrusion vectors, and generates detailed remediation guidance via local Ollama integration.

---

## 🏗️ System Architecture

AetherSniff operates via a lightweight Node.js event bridge that interacts with the network interfaces using either active `tshark` capture loops or passive tailing of a Wireshark GUI log file.

```mermaid
flowchart TD
    subgraph Network Data Sources
        tshark["TShark Spawn Processes (Active Capture)"]
        wireshark["Wireshark GUI + Lua Plugin (Passive Mode)"]
    end

    subgraph Node.js Backend Bridge
        server["server.js (Express & WebSockets)"]
        ids["security_engine.js (Stateful IDS Engine)"]
        server_log["stream_log.json"]
        pcap_temp["temp_capture.pcap"]
        
        wireshark -->|Lua JSON stream| server_log
        server_log -->|fs.watch| server
        tshark -->|stdout streaming| server
        tshark -->|Raw pcap storage| pcap_temp
    end

    subgraph local_AI_Engine ["Local AI Engine"]
        ollama["Ollama Server (127.0.0.1:11434)"]
    end

    subgraph Frontend_SPA ["Frontend Single Page Application (SPA)"]
        app["index.html + app.js (Tailored Dark Theme)"]
        chart["Chart.js (Volume & Protocols)"]
        audio["Web Audio API (Alert Chimes)"]
    end

    server <-->|WebSocket Connection| app
    server <-->|HTTP POST /api/generate| ollama
    ids -->|Stateful Threat Analysis| server
    tshark -->|On-demand dissection| server
    app -->|Interactions & Charts| chart
    app -->|Sound Synth| audio
```

---

## ✨ Features

- **Unified Single Page Application (SPA)**: Zero-reload interface preserving charts, stream connection states, and analysis windows across views.
- **Active & Passive Captures**:
  - **Active Capture**: Spawns `tshark` in the background to capture packets, write raw pcap files, and stream summaries.
  - **Passive GUI Capture**: Integrates with standard Wireshark Desktop GUI through a custom Lua tap listener script.
- **Stateful Intrusion Detection System (IDS)**: Evaluates network anomalies, port scans, SYN flooding, ARP spoofing, and DNS tunnels.
- **Ollama AI Integration**: Analyzes network packets and threat payloads using local models (e.g., `llama3`, `phi3`, `tinyllama`) in real-time, streaming remediation steps directly into the dashboard.
- **Protocol Dissection Tree**: Queries and displays the full dissected packet metadata block on-demand, mirroring Wireshark's GUI pane.
- **Acoustic Warning System**: Emits severity-based warnings via Web Audio API synth oscillators.

---

## 📋 Requirements

Before starting, ensure you have the following installed:
1.  **Node.js** (v18.x or newer)
2.  **Wireshark** (Must have `tshark.exe` in path, default: `C:\Program Files\Wireshark\tshark.exe`)
3.  **Ollama** (Running locally on `http://127.0.0.1:11434`)

---

## ⚙️ Installation & Setup

### 1. Clone & Install Dependencies
Navigate to the `backend/` directory and install the required Node.js packages:
```bash
cd backend
npm install
```

### 2. Configure Wireshark GUI Lua Plugin (Optional for Passive Mode)
If you wish to stream live traffic from your native Wireshark GUI instead of the web interface:
1.  Copy `extension/web_stream_plugin.lua` to your Wireshark plugins directory:
    *   **Windows**: `%APPDATA%\Wireshark\plugins\`
    *   **macOS/Linux**: `~/.local/lib/wireshark/plugins/` (or check Wireshark Help > About > Folders).
2.  Open the Lua file and verify that the `log_path` points to the correct location of your project's `stream_log.json` file.
3.  Start Wireshark GUI—you will see a confirmation console message: `[Web Stream Extension] Loaded`.

### 3. Setup Local Ollama Models
Ensure you have downloaded at least one Ollama model. We recommend `llama3` or a lightweight model like `tinyllama` if your computer is constrained by RAM:
```bash
ollama pull llama3
ollama pull tinyllama
```

---

## 🚀 Running the Platform

### Start the Server
Run the backend Node.js bridge server:
```bash
cd backend
node server.js
```

### Access the Dashboard
Open your web browser and go to:
```url
http://localhost:3000/
```

### Capturing Traffic
*   **Via Web Dashboard (Recommended)**: Select an interface from the dropdown on the top right and click **Start Capture**. Click any packet to inspect its raw headers.
*   **Via Wireshark GUI**: Launch your Wireshark application and select an interface. Packets will automatically stream from the GUI to your browser dashboard.
