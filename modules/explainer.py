"""
Packet Explainer - Enhanced human-readable explanations
Uses optional small HuggingFace model or smart rule-based fallback
"""

from typing import Dict, Any, List
import logging

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Optional: Try to load a small, fast local LLM
llm_pipeline = None
try:
    from transformers import pipeline, set_seed
    # Using DistilGPT-2 (smaller and faster than GPT-2)
    llm_pipeline = pipeline(
        "text-generation", 
        model="distilgpt2",
        max_length=150,
        device=-1  # CPU only
    )
    set_seed(42)
    logger.info("✅ Local LLM loaded: distilgpt2")
except Exception as e:
    logger.info("⚡ Using enhanced rule-based explanations (no LLM needed)")


class SimpleExplainer:
    """Enhanced packet explainer with optional LLM support"""
    
    def __init__(self):
        self.service_ports = {
            20: "FTP Data Transfer", 21: "FTP Control", 22: "SSH (Secure Shell)",
            23: "Telnet", 25: "Email (SMTP)", 53: "DNS Lookup", 80: "Web (HTTP)",
            110: "Email (POP3)", 143: "Email (IMAP)", 443: "Secure Web (HTTPS)",
            3389: "Remote Desktop", 3306: "MySQL Database", 5432: "PostgreSQL Database",
            8080: "Web Proxy", 8443: "Secure Web Alt", 8009: "Apache JServ",
            6667: "IRC Chat", 5353: "Network Discovery", 137: "NetBIOS",
            445: "File Sharing (SMB)", 5000: "UPnP", 1900: "SSDP"
        }
    
    def explain(self, pkt_json: Dict[str, Any], mode: str = "auto") -> str:
        """Generate human-readable packet explanation"""
        return self._enhanced_rule_explain(pkt_json)
    
    def _enhanced_rule_explain(self, packet: Dict[str, Any]) -> str:
        """Enhanced human-readable rule-based explanation for non-technical users"""
        layers = [l["name"].lower() for l in packet.get("layers", [])]
        meta = packet.get("capture_meta", {})
        
        src = meta.get("src_host", "unknown")
        dst = meta.get("dst_host", "unknown")
        length = meta.get("length", 0)
        
        # Initialize lists
        explanation_lines = []
        technical_details = []
        
        # === LINE 1: WHAT IS HAPPENING ===
        what_happening = self._get_simple_description(src, dst, layers)
        explanation_lines.append(f"📌 **What's Happening:** {what_happening}")
        
        # === LINE 2: TECHNICAL DETAILS ===
        # Connection info
        if src != "unknown" and dst != "unknown":
            if self._is_local_ip(src) and self._is_local_ip(dst):
                technical_details.append(f"Between devices: {src} ↔ {dst}")
            elif self._is_local_ip(src):
                technical_details.append(f"From your device ({src}) to internet ({dst})")
            elif self._is_local_ip(dst):
                technical_details.append(f"From internet ({src}) to your device ({dst})")
        
        # Protocol details
        pkt_layers = packet.get("layers", [])
        
        if "tcp" in layers:
            tcp_detail = self._get_tcp_detail(pkt_layers)
            if tcp_detail:
                technical_details.append(tcp_detail)
        
        if "udp" in layers:
            udp_detail = self._get_udp_detail(pkt_layers)
            if udp_detail:
                technical_details.append(udp_detail)
        
        if "http" in layers:
            http_detail = self._get_http_detail(pkt_layers)
            if http_detail:
                technical_details.append(http_detail)
        
        if "dns" in layers:
            dns_detail = self._get_dns_detail(pkt_layers)
            if dns_detail:
                technical_details.append(dns_detail)
        
        if "tls" in layers or "ssl" in layers:
            technical_details.append("Encrypted with TLS/SSL for security")
        
        # Size info
        if length > 0:
            technical_details.append(f"Packet size: {length} bytes")
        
        if technical_details:
            explanation_lines.append(f"🔧 **Technical Details:** {' • '.join(technical_details[:3])}")
        
        # === LINE 3: WHY IT MATTERS ===
        why_matters = self._get_why_it_matters(layers, src, dst)
        explanation_lines.append(f"💡 **Why It Matters:** {why_matters}")
        
        return "\n".join(explanation_lines)
    
    def _get_simple_description(self, src: str, dst: str, layers: List[str]) -> str:
        """Generate simple description for beginners"""
        if "http" in layers:
            return "Your computer is loading a website (unencrypted)"
        
        if "https" in layers or "tls" in layers or "ssl" in layers:
            return "Your computer is securely browsing a website (encrypted)"
        
        if "dns" in layers:
            return "Your computer is looking up a website address (like finding a phone number)"
        
        if "arp" in layers:
            return "Devices on your network are introducing themselves to each other"
        
        if "icmp" in layers:
            return "Your computer is checking if another computer is reachable (like a ping)"
        
        if "icmpv6" in layers:
            return "Devices are discovering each other on the modern internet (IPv6)"
        
        # TCP/UDP generic
        if "tcp" in layers or "udp" in layers:
            if self._is_local_ip(src) and not self._is_local_ip(dst):
                return "Your computer is communicating with a server on the internet"
            elif not self._is_local_ip(src) and self._is_local_ip(dst):
                return "A server on the internet is sending data to your computer"
            elif self._is_local_ip(src) and self._is_local_ip(dst):
                return "Two devices on your local network are talking to each other"
        
        return "Network communication is happening between devices"
    
    def _get_tcp_detail(self, layers: List[Dict]) -> str:
        """Get TCP details"""
        tcp = next((l["fields"] for l in layers if l.get("name", "").lower() == "tcp"), {})
        dst_port = tcp.get("dstport") or tcp.get("dport")
        
        if dst_port:
            try:
                service = self.service_ports.get(int(dst_port), f"port {dst_port}")
                flags = str(tcp.get("flags_str", ""))
                
                if "SYN" in flags and "ACK" not in flags:
                    return f"Starting a connection to {service}"
                elif "FIN" in flags:
                    return f"Closing connection to {service}"
                else:
                    return f"Using {service}"
            except:
                return "TCP connection"
        
        return "TCP connection"
    
    def _get_udp_detail(self, layers: List[Dict]) -> str:
        """Get UDP details"""
        udp = next((l["fields"] for l in layers if l.get("name", "").lower() == "udp"), {})
        dst_port = udp.get("dstport") or udp.get("dport")
        
        if dst_port:
            try:
                service = self.service_ports.get(int(dst_port), f"port {dst_port}")
                return f"Fast communication using {service}"
            except:
                return "UDP datagram"
        
        return "UDP datagram"
    
    def _get_http_detail(self, layers: List[Dict]) -> str:
        """Get HTTP details"""
        http = next((l["fields"] for l in layers if l.get("name", "").lower() == "http"), {})
        method = http.get("request_method")
        host = http.get("host", "")
        
        if method == "GET":
            return f"Downloading data from {host}" if host else "Downloading data"
        elif method == "POST":
            return f"Uploading data to {host}" if host else "Uploading data"
        
        return "Web traffic"
    
    def _get_dns_detail(self, layers: List[Dict]) -> str:
        """Get DNS details"""
        dns = next((l["fields"] for l in layers if l.get("name", "").lower() == "dns"), {})
        query = dns.get("qry_name")
        
        if query:
            return f"Looking up address for: {query}"
        
        return "Domain name lookup"
    
    def _get_why_it_matters(self, layers: List[str], src: str, dst: str) -> str:
        """Explain why this packet matters to beginners"""
        if "http" in layers:
            return "⚠️  This is unencrypted - anyone can read this data. Modern websites should use HTTPS instead."
        
        if "https" in layers or "tls" in layers or "ssl" in layers:
            return "✅ This is secure - your data is encrypted so nobody can spy on your browsing."
        
        if "dns" in layers:
            return "This happens every time you visit a website - it's how your computer finds where websites are located."
        
        if "arp" in layers:
            return "This is normal network chatter - devices need to know each other's addresses to communicate."
        
        if "icmp" in layers:
            return "This is like saying 'hello' to check if a computer is online and responding."
        
        if "icmpv6" in layers:
            return "This is your devices getting ready to use the modern internet (IPv6) which has more addresses available."
        
        # Generic TCP/UDP
        if self._is_local_ip(src) and not self._is_local_ip(dst):
            return "Your device is reaching out to the internet - this is normal when using apps or browsing."
        elif not self._is_local_ip(src) and self._is_local_ip(dst):
            return "The internet is responding to your request - like a website sending you the page you asked for."
        elif self._is_local_ip(src) and self._is_local_ip(dst):
            return "This is local traffic - like your phone talking to your printer or smart TV."
        
        return "This is normal network activity - devices constantly send these messages to communicate."
    
    def _is_local_ip(self, ip: str) -> bool:
        """Check if IP is local/private"""
        if ip == "unknown":
            return False
        return (ip.startswith("192.168.") or ip.startswith("10.") or 
                ip.startswith("172.16.") or ip.startswith("172.17.") or
                ip.startswith("172.18.") or ip.startswith("172.19.") or
                ip.startswith("172.20.") or ip.startswith("172.21.") or
                ip.startswith("172.22.") or ip.startswith("172.23.") or
                ip.startswith("172.24.") or ip.startswith("172.25.") or
                ip.startswith("172.26.") or ip.startswith("172.27.") or
                ip.startswith("172.28.") or ip.startswith("172.29.") or
                ip.startswith("172.30.") or ip.startswith("172.31."))
    
    def explain_batch(self, packets: List[Dict[str, Any]]) -> str:
        """Analyze multiple packets for summary"""
        from collections import Counter
        
        if not packets:
            return "No packets to analyze"
        
        # Gather statistics
        protocols = Counter()
        sources = Counter()
        destinations = Counter()
        services = Counter()
        
        for pkt in packets:
            try:
                layers = pkt.get("layers", [])
                for layer in layers:
                    proto = layer.get("name", "").upper()
                    if proto:
                        protocols[proto] += 1
                
                meta = pkt.get("capture_meta", {})
                src = meta.get("src_host")
                dst = meta.get("dst_host")
                
                if src and src != "unknown":
                    sources[src] += 1
                if dst and dst != "unknown":
                    destinations[dst] += 1
                
                # Detect services
                for layer in layers:
                    if layer.get("name", "").lower() == "tcp":
                        fields = layer.get("fields", {})
                        port = fields.get("dstport") or fields.get("dport")
                        if port:
                            try:
                                service = self.service_ports.get(int(port), f"Port {port}")
                                services[service] += 1
                            except:
                                pass
            except:
                continue
        
        # Build summary
        summary_parts = [f"📊 **Traffic Summary** ({len(packets)} packets analyzed)"]
        
        if protocols:
            proto_str = ', '.join([f'{p} ({c})' for p, c in protocols.most_common(3)])
            summary_parts.append(f"\n🔹 **Top Protocols**: {proto_str}")
        
        if sources:
            summary_parts.append("\n🔹 **Most Active Sources**: ")
            for ip, count in sources.most_common(3):
                summary_parts.append(f"   • {ip} sent {count} packets")
        
        if destinations:
            summary_parts.append("\n🔹 **Most Contacted Destinations**:")
            for ip, count in destinations.most_common(3):
                summary_parts.append(f"   • {ip} received {count} packets")
        
        if services:
            svc_str = ', '.join([f'{s} ({c})' for s, c in services.most_common(3)])
            summary_parts.append(f"\n🔹 **Services Used**: {svc_str}")
        
        return '\n'.join(summary_parts)


# Legacy function for backward compatibility
def explain_packet(packet_json: Dict[str, Any]) -> str:
    """Legacy function - creates explainer and returns explanation"""
    explainer = SimpleExplainer()
    return explainer.explain(packet_json)


def simple_rule_explain(packet: Dict[str, Any]) -> str:
    """Legacy function - basic rule-based explanation"""
    explainer = SimpleExplainer()
    return explainer._enhanced_rule_explain(packet)