"""
File Analyzer - Analyzes PCAP/PCAPNG files with enhanced explanations
"""

import pyshark
from pathlib import Path
from typing import Dict, Any, List
from rich.console import Console
from modules.explainer import SimpleExplainer  # Uses enhanced explainer

console = Console()


class FileAnalyzer:
    """Analyzes capture files with human-readable explanations"""
    
    def __init__(self):
        self.packets = []
        self.filename = None
        self.explainer = SimpleExplainer()
    
    def analyze_file(self, filepath: str) -> List[Dict[str, Any]]:
        """
        Analyze PCAP/PCAPNG file and generate human-readable explanations
        
        Args:
            filepath: Path to capture file
        
        Returns:
            List of packets with explanations
        """
        file_path = Path(filepath)
        self.filename = file_path.name
        
        # Load packets
        console.print(f"[cyan]Loading file: {self.filename}[/cyan]")
        console.print(f"[dim]Size: {file_path.stat().st_size / 1024:.2f} KB[/dim]\n")
        
        with console.status("[cyan]Reading packets...", spinner="dots"):
            if not self._load_packets(str(file_path)):
                return []
        
        console.print(f"[green]✅ Loaded {len(self.packets)} packets[/green]\n")
        
        # Analyze and generate explanations
        with console.status("[cyan]Generating human-readable explanations...", spinner="dots"):
            results = self._generate_explanations()
        
        console.print(f"[green]✅ Analysis complete - Generated {len(results)} explanations[/green]")
        
        # Generate batch analysis if enough packets
        if len(results) >= 10:
            console.print("\n[cyan]📊 Generating traffic summary...[/cyan]\n")
            batch_summary = self.explainer.explain_batch([r['packet'] for r in results])
            console.print(batch_summary)
        
        return results
    
    def _load_packets(self, filepath: str) -> bool:
        """Load packets from file"""
        try:
            cap = pyshark.FileCapture(filepath)
            
            self.packets = []
            for packet in cap:
                self.packets.append(packet)
            
            cap.close()
            return True
        
        except Exception as e:
            console.print(f"[red]❌ Error loading file: {e}[/red]")
            return False
    
    def _generate_explanations(self) -> List[Dict[str, Any]]:
        """Generate human-readable explanations for all packets"""
        results = []
        
        for i, packet in enumerate(self.packets, 1):
            try:
                # Convert packet to JSON format
                pkt_json = self._packet_to_json(packet)
                
                # Generate human-readable explanation
                explanation = self.explainer.explain(pkt_json)
                
                # Store result
                results.append({
                    'number': i,
                    'time': pkt_json.get('capture_meta', {}).get('time', 'N/A'),
                    'packet': pkt_json,
                    'explanation': explanation
                })
            
            except Exception as e:
                # If explanation fails, add basic info
                results.append({
                    'number': i,
                    'time': 'N/A',
                    'packet': {},
                    'explanation': f"Packet #{i} - Unable to analyze: {str(e)}"
                })
        
        return results
    
    def _packet_to_json(self, pkt) -> Dict[str, Any]:
        """Convert packet to JSON format for explanation"""
        pkt_json = {"capture_meta": {}, "layers": []}
        
        try:
            if hasattr(pkt, 'sniff_time'):
                pkt_json["capture_meta"]["time"] = str(pkt.sniff_time)
            
            if hasattr(pkt, 'length'):
                pkt_json["capture_meta"]["length"] = int(pkt.length)
            
            if hasattr(pkt, 'ip'):
                pkt_json["capture_meta"]["src_host"] = getattr(pkt.ip, 'src', None)
                pkt_json["capture_meta"]["dst_host"] = getattr(pkt.ip, 'dst', None)
            
            for layer in pkt.layers:
                fields = {}
                for field_name in layer.field_names:
                    try:
                        fields[field_name] = getattr(layer, field_name)
                    except:
                        pass
                
                pkt_json["layers"].append({
                    "name": layer.layer_name.upper(),
                    "fields": fields
                })
        
        except Exception as e:
            pkt_json["error"] = str(e)
        
        return pkt_json
    
    def export_results(self, results: List[Dict], filename: str):
        """Export analysis results with explanations and batch summary to file"""
        try:
            with open(filename, 'w', encoding='utf-8') as f:
                f.write("="*80 + "\n")
                f.write("WIRESHARK COPILOT - FILE ANALYSIS\n")
                f.write("="*80 + "\n\n")
                
                f.write(f"File: {self.filename}\n")
                f.write(f"Total Packets: {len(results)}\n")
                
                if results:
                    f.write(f"First Packet: {results[0].get('time', 'N/A')}\n")
                    f.write(f"Last Packet: {results[-1].get('time', 'N/A')}\n")
                
                f.write("\n" + "="*80 + "\n")
                f.write("PACKET-BY-PACKET ANALYSIS\n")
                f.write("="*80 + "\n\n")
                
                # Write individual packet explanations
                for r in results:
                    f.write(f"Packet #{r['number']}:\n")
                    f.write(f"  Time: {r.get('time', 'N/A')}\n")
                    
                    # Write explanation (handle multi-line)
                    explanation = r['explanation']
                    lines = explanation.split('\n')
                    f.write(f"  {lines[0]}\n")
                    for line in lines[1:]:
                        f.write(f"  {line}\n")
                    f.write("\n")
                
                # Add batch analysis summary
                if len(results) >= 10:
                    f.write("\n" + "="*80 + "\n")
                    f.write("TRAFFIC SUMMARY\n")
                    f.write("="*80 + "\n\n")
                    batch_summary = self.explainer.explain_batch([r['packet'] for r in results])
                    
                    # Remove markdown formatting for plain text
                    clean_summary = batch_summary.replace('**', '').replace('🔹', ' -')
                    f.write(clean_summary)
                    f.write("\n\n")
                
                f.write("="*80 + "\n")
            
            console.print(f"[green]✅ Analysis exported to {filename}[/green]")
        
        except Exception as e:
            console.print(f"[red]❌ Export failed: {e}[/red]")