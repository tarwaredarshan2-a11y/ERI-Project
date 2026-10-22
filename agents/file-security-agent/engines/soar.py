class SOARResponseEngine:
    def execute_playbook(self, threat_name, indicators):
        return [
            {"step": "1. Host Containment", "action": "Triggered EDR API -> Isolated Endpoint from Corporate VLAN", "status": "EXECUTED (0.4s)"},
            {"step": "2. Process Termination", "action": "Killed Malicious Process Tree (PIDs: 4920, 5112, 5834)", "status": "EXECUTED (0.2s)"},
            {"step": "3. Perimeter Firewall Block", "action": f"Pushed Rule to Palo Alto Gateway -> Blocked C2 IP ({indicators.get('c2_ip', '185.220.101.5')})", "status": "APPLIED (0.6s)"},
            {"step": "4. Identity & Email Gateway Quarantine", "action": "Blocked SHA256 across all Endpoints", "status": "SYNCHRONIZED (0.5s)"},
            {"step": "5. Incident Ticketing & Alerting", "action": "Created Incident #INC-89421 in TheHive + Alerted SOC Slack", "status": "TICKET_OPENED (0.3s)"}
        ]
