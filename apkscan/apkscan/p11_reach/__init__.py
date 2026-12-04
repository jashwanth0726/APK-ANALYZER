"""Phase 3.5: entry-point reachability over the disassembly call graph."""
from .reach import EntryPoint, ReachResult, analyze_reachability, annotate_hits

__all__ = ["EntryPoint", "ReachResult", "analyze_reachability", "annotate_hits"]
