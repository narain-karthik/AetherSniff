// AetherSniff Intrusion Detection System (IDS) Engine
class SecurityEngine {
    constructor() {
        this.reset();
    }

    reset() {
        // Port Scanning State
        this.portScanTracker = new Map(); // srcIP -> { ports: Set, timestamp: number }
        
        // SYN Flood State
        this.synFloodTracker = new Map(); // srcIP -> { synCount: number, timestamp: number }
        
        // ARP Spoofing Cache
        this.arpCache = new Map(); // ipAddress -> macAddress
        
        // Cooldowns to prevent spamming duplicate alerts
        this.cooldowns = new Map(); // alertKey -> lastAlertTime
    }

    analyzePacket(packet) {
        const alerts = [];
        const now = Date.now();

        // 1. Port Scan Detection (TCP or UDP)
        if (packet.proto && (packet.proto.toLowerCase().includes('tcp') || packet.proto.toLowerCase().includes('udp'))) {
            const dstPort = packet.dstPort;
            if (dstPort && packet.src) {
                let tracker = this.portScanTracker.get(packet.src);
                if (!tracker || (now - tracker.timestamp > 5000)) {
                    // Reset or initialize after 5 seconds
                    tracker = { ports: new Set(), timestamp: now };
                    this.portScanTracker.set(packet.src, tracker);
                }
                tracker.ports.add(dstPort);

                // Trigger alert if unique ports scanned > 15
                if (tracker.ports.size > 15) {
                    const cooldownKey = `portscan-${packet.src}`;
                    if (!this.isCooldownActive(cooldownKey, now, 10000)) { // 10s cooldown
                        alerts.push({
                            id: `alert-${Date.now()}-${packet.num}`,
                            timestamp: now,
                            type: 'Port Scan Reconnaissance',
                            severity: 'high',
                            description: `Host ${packet.src} scanned ${tracker.ports.size} unique ports in under 5 seconds (suspicious host discovery activity).`,
                            packet: packet
                        });
                        this.cooldowns.set(cooldownKey, now);
                    }
                }
            }
        }

        // 2. TCP SYN Flood Detection
        if (packet.proto && packet.proto.toLowerCase().includes('tcp') && packet.tcpFlags) {
            // TCP SYN flag is 0x0002. Under TShark flags representation, check if it's set
            const isSyn = (parseInt(packet.tcpFlags, 16) & 0x0002) !== 0;
            const isAck = (parseInt(packet.tcpFlags, 16) & 0x0010) !== 0;

            if (isSyn && !isAck && packet.src) {
                let tracker = this.synFloodTracker.get(packet.src);
                if (!tracker || (now - tracker.timestamp > 3000)) {
                    tracker = { synCount: 0, timestamp: now };
                    this.synFloodTracker.set(packet.src, tracker);
                }
                tracker.synCount++;

                if (tracker.synCount > 80) {
                    const cooldownKey = `synflood-${packet.src}`;
                    if (!this.isCooldownActive(cooldownKey, now, 15000)) { // 15s cooldown
                        alerts.push({
                            id: `alert-${Date.now()}-${packet.num}`,
                            timestamp: now,
                            type: 'SYN Flood DoS Attack',
                            severity: 'critical',
                            description: `Host ${packet.src} sent over ${tracker.synCount} TCP SYN connection requests in under 3 seconds without handshakes.`,
                            packet: packet
                        });
                        this.cooldowns.set(cooldownKey, now);
                    }
                }
            }
        }

        // 3. ARP Spoofing / Poisoning Detection
        if (packet.proto && packet.proto.toLowerCase().includes('arp')) {
            const opcode = packet.arpOpcode; // 1 = Request, 2 = Reply
            const srcIp = packet.arpSrcIp;
            const srcMac = packet.arpSrcMac;

            if (srcIp && srcMac && (opcode === '1' || opcode === '2')) {
                const oldMac = this.arpCache.get(srcIp);
                if (oldMac && oldMac !== srcMac) {
                    // Conflicting MAC mapping detected!
                    const cooldownKey = `arpspoof-${srcIp}`;
                    if (!this.isCooldownActive(cooldownKey, now, 12000)) { // 12s cooldown
                        alerts.push({
                            id: `alert-${Date.now()}-${packet.num}`,
                            timestamp: now,
                            type: 'ARP Poisoning (MitM)',
                            severity: 'critical',
                            description: `IP address ${srcIp} claimed by MAC address ${srcMac} (conflicts with previously known MAC ${oldMac}). Possible Man-in-the-Middle attack.`,
                            packet: packet
                        });
                        this.cooldowns.set(cooldownKey, now);
                    }
                }
                // Store/update mapping
                this.arpCache.set(srcIp, srcMac);
            }
        }

        // 4. DNS Tunneling & Payload Anomalies
        if (packet.proto && packet.proto.toLowerCase().includes('dns') && packet.info) {
            // Check for potential DNS Tunneling payloads in Standard Queries
            const dnsQueryMatch = packet.info.match(/Standard query (?:0x[0-9a-fA-F]+\s+)?([a-zA-Z0-9_\-\.]+)/);
            if (dnsQueryMatch && dnsQueryMatch[1]) {
                const queryName = dnsQueryMatch[1];
                if (queryName.length > 55) {
                    const cooldownKey = `dns-tunnel-${packet.src}`;
                    if (!this.isCooldownActive(cooldownKey, now, 8000)) { // 8s cooldown
                        alerts.push({
                            id: `alert-${Date.now()}-${packet.num}`,
                            timestamp: now,
                            type: 'DNS Data Tunneling',
                            severity: 'medium',
                            description: `Suspicious DNS query length detected from ${packet.src}. Queried host "${queryName}" is abnormally long (${queryName.length} chars).`,
                            packet: packet
                        });
                        this.cooldowns.set(cooldownKey, now);
                    }
                }
            }

            // Check for large DNS packet sizes (often amplification attacks or tunneling payloads)
            if (packet.len > 1200) {
                const cooldownKey = `dns-size-${packet.src}`;
                if (!this.isCooldownActive(cooldownKey, now, 10000)) {
                    alerts.push({
                        id: `alert-${Date.now()}-${packet.num}`,
                        timestamp: now,
                        type: 'Abnormally Large DNS Message',
                        severity: 'low',
                        description: `Large DNS packet (${packet.len} bytes) detected from ${packet.src} (potential payload exfiltration or amplification).`,
                        packet: packet
                    });
                    this.cooldowns.set(cooldownKey, now);
                }
            }
        }

        return alerts;
    }

    isCooldownActive(key, now, duration) {
        const lastAlert = this.cooldowns.get(key);
        if (lastAlert && (now - lastAlert < duration)) {
            return true;
        }
        return false;
    }
}

module.exports = SecurityEngine;
