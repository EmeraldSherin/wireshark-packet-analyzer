"""
Wireshark Copilot - Main Entry Point
Single command to run everything
"""

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.prompt import Prompt, Confirm
from rich import print as rprint
import sys
from pathlib import Path

# Import modules
from modules.interface_detector import InterfaceDetector
from modules.live_capture import LiveCaptureManager
from modules.file_analyzer import FileAnalyzer
from modules.ui_components import UIComponents

console = Console()
ui = UIComponents()


class WiresharkCopilot:
    """Main application controller"""
    
    def __init__(self):
        self.detector = InterfaceDetector()
        self.live_manager = LiveCaptureManager()
        self.file_analyzer = FileAnalyzer()
        self.interfaces = []
    
    def initialize(self):
        """Initialize and detect interfaces"""
        console.clear()
        ui.show_header()
        
        with console.status("[cyan]Detecting network interfaces...", spinner="dots"):
            self.interfaces = self.detector.get_interfaces()
        
        if not self.interfaces:
            console.print("\n[red]❌ No network interfaces found![/red]")
            console.print("[yellow]Please ensure Wireshark/tshark is installed.[/yellow]")
            return False
        
        console.print(f"\n[green]✅ Found {len(self.interfaces)} network interface(s)[/green]")
        return True
    
    def show_main_menu(self):
        """Display main menu and handle selection"""
        while True:
            console.print("\n")
            
            # Create menu table
            table = Table(show_header=False, box=None, padding=(0, 2))
            table.add_column("Option", style="cyan bold", width=8)
            table.add_column("Description", style="white")
            
            table.add_row("1", "🔴 Live Packet Capture")
            table.add_row("2", "📁 Analyze Capture File (PCAP/PCAPNG)")
            table.add_row("3", "❌ Exit")
            
            console.print(Panel(table, title="[bold cyan]Main Menu[/bold cyan]", border_style="cyan"))
            
            choice = Prompt.ask("\n[bold]Select option[/bold]", choices=["1", "2", "3"], default="1")
            
            if choice == "1":
                self.handle_live_capture()
            elif choice == "2":
                self.handle_file_analysis()
            elif choice == "3":
                console.print("\n[cyan]👋 Goodbye![/cyan]\n")
                sys.exit(0)
    
    def handle_live_capture(self):
        """Handle live capture workflow"""
        console.clear()
        console.print("\n[bold cyan]═══ Live Packet Capture ═══[/bold cyan]\n")
        
        # Show interfaces
        ui.display_interfaces_table(self.interfaces)
        
        # Select interface
        max_choice = len(self.interfaces)
        choice = Prompt.ask(
            f"\n[bold]Select interface (1-{max_choice})[/bold]",
            default="1"
        )
        
        try:
            idx = int(choice) - 1
            if idx < 0 or idx >= len(self.interfaces):
                console.print("[red]Invalid selection[/red]")
                return
            
            selected = self.interfaces[idx]
        except ValueError:
            console.print("[red]Please enter a valid number[/red]")
            return
        
        # Get capture options
        console.print(f"\n[green]✅ Selected: {selected['friendly_name']}[/green]")
        
        packet_count = Prompt.ask(
            "\n[bold]Number of packets to capture[/bold]",
            default="20"
        )
        
        try:
            packet_count = int(packet_count)
        except:
            packet_count = 20
        
        # Optional filter
        console.print("\n[dim]Display filters (optional):[/dim]")
        console.print("[dim]  Examples: http, tcp.port==80, dns[/dim]")
        display_filter = Prompt.ask(
            "[bold]Filter[/bold]",
            default=""
        )
        
        if not display_filter.strip():
            display_filter = None
        
        # Start capture
        console.print("\n[cyan]🔴 Starting capture...[/cyan]\n")
        
        results = self.live_manager.capture(
            interface=selected['name'],
            count=packet_count,
            display_filter=display_filter
        )
        
        if results:
            # Show all packets with AI explanations
            ui.show_all_packets(results)
            
            # Export option
            if Confirm.ask("\n[bold]Export to file?[/bold]", default=False):
                filename = Prompt.ask("[bold]Filename[/bold]", default="capture.txt")
                self.live_manager.export_results(results, filename)
        
        console.input("\n[dim]Press Enter to continue...[/dim]")
    
    def handle_file_analysis(self):
        """Handle file analysis workflow"""
        console.clear()
        console.print("\n[bold cyan]═══ PCAP/PCAPNG File Analysis ═══[/bold cyan]\n")
        
        # Get file path
        filepath = Prompt.ask("[bold]Enter path to PCAP/PCAPNG file[/bold]")
        filepath = filepath.strip().strip('"').strip("'")
        
        if not filepath:
            console.print("[red]No file specified[/red]")
            return
        
        # Validate file
        file_path = Path(filepath)
        if not file_path.exists():
            console.print(f"[red]❌ File not found: {filepath}[/red]")
            return
        
        if file_path.suffix.lower() not in ['.pcap', '.pcapng']:
            console.print("[red]❌ Invalid file type. Only .pcap and .pcapng supported[/red]")
            return
        
        # Analyze file
        console.print("\n")
        results = self.file_analyzer.analyze_file(str(file_path))
        
        if results:
            # Show all packets with AI explanations
            ui.show_all_packets(results)
            
            # Export option
            if Confirm.ask("\n[bold]Export to file?[/bold]", default=False):
                filename = Prompt.ask("[bold]Filename[/bold]", default="analysis.txt")
                self.file_analyzer.export_results(results, filename)
        
        console.input("\n[dim]Press Enter to continue...[/dim]")


def main():
    """Main entry point"""
    try:
        app = WiresharkCopilot()
        
        if not app.initialize():
            sys.exit(1)
        
        app.show_main_menu()
        
    except KeyboardInterrupt:
        console.print("\n\n[yellow]👋 Goodbye![/yellow]\n")
        sys.exit(0)
    except Exception as e:
        console.print(f"\n[red]❌ Error: {e}[/red]\n")
        import traceback
        traceback.print_exc()
        sys.exit(1)


if __name__ == "__main__":
    main()