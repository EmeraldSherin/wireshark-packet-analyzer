"""
Wireshark Copilot Modules
Core functionality for packet capture and analysis
"""

from .interface_detector import InterfaceDetector
from .live_capture import LiveCaptureManager
from .file_analyzer import FileAnalyzer
from .explainer import SimpleExplainer
from .ui_components import UIComponents

__all__ = [
    'InterfaceDetector',
    'LiveCaptureManager',
    'FileAnalyzer',
    'SimpleExplainer',
    'UIComponents'
]

__version__ = '2.0.0'