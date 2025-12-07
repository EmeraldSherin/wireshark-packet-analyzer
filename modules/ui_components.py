"""
UI Components - Enhanced presentation layer
"""

from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich import box

console = Console()


class UIComponents:
    """Handles all UI display components"""
    
    def show_header(self):
        """Show application header"""
        header = """[bold cyan]Wireshark Copilot v2.0[/bold cyan]
[dim]Live Capture + AI Packet Explanations[/dim]"""
        
        console.print(Panel(
            header,
            border_style="cyan",
            padding=(1, 2)
        ))
    
    def display_interfaces_table(self, interfaces):
        """Display network interfaces in a clean table"""
        table = Table(
            title="🌐 Network Interfaces",
            show_header=True,
            header_style="bold cyan",
            border_style="cyan",
            box=box.ROUNDED
        )
        
        table.add_column("#", style="cyan bold", width=4, justify="center")
        table.add_column("Interface Name", style="yellow", width=35)
        table.add_column("IP Address", style="green", width=15)
        table.add_column("Status", style="bold", width=12, justify="center")
        
        for i, iface in enumerate(interfaces, 1):
            status = iface.get('status', 'unknown')
            
            # Color-code status
            if status == 'active':
                status_display = "[green]● ACTIVE[/green]"
            elif status == 'idle_with_activity':
                status_display = "[yellow]● READY[/yellow]"
            else:
                status_display = "[dim]○ IDLE[/dim]"
            
            friendly_name = iface.get('friendly_name', iface.get('name', 'Unknown'))
            
            # Truncate long names
            if len(friendly_name) > 33:
                friendly_name = friendly_name[:30] + "..."
            
            table.add_row(
                str(i),
                friendly_name,
                iface.get('ip', '0.0.0.0'),
                status_display
            )
        
        console.print(table)
    
    def show_all_packets(self, results):
        """Show all captured packets with AI explanations"""
        console.print("\n[bold green]═══ Packet Analysis Complete ═══[/bold green]\n")
        
        # Show quick summary
        total = len(results)
        first_time = results[0].get('time', 'N/A') if results else 'N/A'
        last_time = results[-1].get('time', 'N/A') if results else 'N/A'
        
        summary_text = f"""[bold]Capture Summary:[/bold]

  • Total Packets Captured: [cyan]{total}[/cyan]
  • First Packet: [cyan]{first_time}[/cyan]
  • Last Packet: [cyan]{last_time}[/cyan]
"""
        
        console.print(Panel(summary_text, border_style="green", padding=(0, 2)))
        
        # Show all packets with enhanced AI explanations
        console.print(f"\n[bold yellow]📦 All Captured Packets with AI Analysis:[/bold yellow]\n")
        
        for i, result in enumerate(results, 1):
            pkt_num = result.get('number', i)
            explanation = result.get('explanation', 'No explanation available')
            time = result.get('time', 'N/A')
            
            # Format packet display
            # Show packet number and time
            console.print(f"[bold cyan]Packet #{pkt_num}[/bold cyan] [dim]({time})[/dim]")
            
            # Show AI explanation with proper wrapping
            console.print(f"  {explanation}")
            console.print()  # Add spacing between packets
        
        console.print(f"[bold green]✅ Displayed all {total} packets[/bold green]")
    
    def show_capture_summary(self, results):
        """Show brief capture summary (deprecated - use show_all_packets instead)"""
        self.show_all_packets(results)
    
    def show_file_summary(self, summary):
        """Show file analysis summary (deprecated - use show_all_packets instead)"""
        self.show_all_packets(summary)