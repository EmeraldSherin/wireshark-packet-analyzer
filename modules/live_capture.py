"""
Live Capture Manager - Handles packet capture with enhanced explanations
"""

import pyshark
from typing import List, Dict, Any
from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn
from modules.explainer import SimpleExplainer  # Uses enhanced explainer

console = Console()


class LiveCaptureManager:
    """Manages live packet capture with human-readable explanations"""
    
    def __init__(self):
        self.explainer = SimpleExplainer()
        self.results = []
    
    def capture(
        self, 
        interface: str, 
        count: int = 10, 
        display_filter: str = None
    ) -> List[Dict[str, Any]]:
        """
        Capture packets from interface
        
        Args:
            interface: Interface device name
            count: Number of packets to capture
            display_filter: Optional Wireshark filter
        
        Returns:
            List of captured packets with human-readable explanations
        """
        self.results = []
        packet_num = 0
        
        try:
            # Create capture
            if display_filter:
                capture = pyshark.LiveCapture(
                    interface=interface,
                    display_filter=display_filter
                )
            else:
                capture = pyshark.LiveCapture(interface=interface)
            
            # Capture with progress bar
            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                BarColumn(),
                TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
                console=console
            ) as progress:
                
                task = progress.add_task(
                    f"[cyan]Capturing packets...",
                    total=count
                )
                
                for packet in capture.sniff_continuously(packet_count=count):
                    packet_num += 1
                    
                    # Convert to JSON
                    pkt_json = self._packet_to_json(packet)
                    
                    # Generate human-readable explanation
                    explanation = self.explainer.explain(pkt_json)
                    
                    # Store result
                    self.results.append({
                        'number': packet_num,
                        'time': pkt_json.get('capture_meta', {}).get('time', 'N/A'),
                        'packet': pkt_json,
                        'explanation': explanation
                    })
                    
                    # Update progress
                    progress.update(task, advance=1)
                    
                    # Print live (show first line only for brevity)
                    if packet_num <= 10 or packet_num % 5 == 0:
                        first_line = explanation.split('\n')[0]
                        short_exp = first_line[:100] + "..." if len(first_line) > 100 else first_line
                        console.print(f"[dim]#{packet_num:3d}:[/dim] {short_exp}")
            
            # Close capture
            capture.close()
            
            console.print(f"\n[green]✅ Captured {packet_num} packets successfully[/green]")
            
            # Generate batch analysis if enough packets
            if len(self.results) >= 10:
                console.print("\n[cyan]📊 Generating traffic summary...[/cyan]\n")
                batch_summary = self.explainer.explain_batch([r['packet'] for r in self.results])
                console.print(batch_summary)
            
            return self.results
        
        except KeyboardInterrupt:
            console.print(f"\n[yellow]⚠️  Interrupted - Captured {packet_num} packets[/yellow]")
            
            # Still show batch analysis for interrupted captures
            if len(self.results) >= 10:
                console.print("\n[cyan]📊 Generating traffic summary...[/cyan]\n")
                batch_summary = self.explainer.explain_batch([r['packet'] for r in self.results])
                console.print(batch_summary)
            
            return self.results
        
        except Exception as e:
            console.print(f"\n[red]❌ Capture failed: {e}[/red]")
            console.print("\n[yellow]Troubleshooting:[/yellow]")
            console.print("  • Run as Administrator (Windows) or sudo (Linux/Mac)")
            console.print("  • Check interface name is correct")
            console.print("  • Ensure Npcap/WinPcap is installed")
            return self.results
    
    def _packet_to_json(self, pkt) -> Dict[str, Any]:
        """Convert packet to JSON format"""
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
        """Export capture results to file with batch analysis"""
        try:
            with open(filename, 'w', encoding='utf-8') as f:
                f.write("="*80 + "\n")
                f.write("WIRESHARK COPILOT - CAPTURE RESULTS\n")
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
            
            console.print(f"[green]✅ Exported to {filename}[/green]")
        
        except Exception as e:
            console.print(f"[red]❌ Export failed: {e}[/red]")