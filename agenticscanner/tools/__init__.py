"""
Tool wrappers for Kali Linux & pentesting tools.
Each tool is wrapped as a LangChain Tool for agent use.

Includes:
  - Binary tool wrappers (nmap, sqlmap, nikto, etc.) via BaseTool
  - Pure-Python attack tools (CORS, cache poisoning, race conditions, etc.)
  - Research tools (CVE lookup, GitHub exploit search)
"""
from .race_condition_tool import RaceConditionTool
from .cache_poisoning_tool import CachePoisoningTool
from .file_upload_tool import FileUploadTool
from .http_smuggling_tool import HTTPSmugglingTool
from .business_logic_tool import BusinessLogicTool
from .cors_tool import CORSTool
from .dns_tool import DNSTool

__all__ = [
    "RaceConditionTool",
    "CachePoisoningTool",
    "FileUploadTool",
    "HTTPSmugglingTool",
    "BusinessLogicTool",
    "CORSTool",
    "DNSTool",
]
