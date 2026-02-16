"""
Nmap wrapper - Network scanning and service detection.
"""
import xml.etree.ElementTree as ET
import tempfile
import os
from typing import Optional
from .base import BaseTool, ToolResult


class NmapTool(BaseTool):
    name = "nmap"
    description = "Network scanner for port scanning, service detection, OS fingerprinting, and vulnerability scanning"
    binary_name = "nmap"

    def quick_scan(self, target: str, ports: str = "1-1000") -> ToolResult:
        """Quick TCP SYN scan of common ports."""
        cmd = ["nmap", "-sS", "-T4", "--top-ports", "1000", "-oN", "-", target]
        return self._run_command(cmd, timeout=120)

    def full_scan(self, target: str) -> ToolResult:
        """Full port scan with service and version detection."""
        cmd = ["nmap", "-sS", "-sV", "-sC", "-O", "-p-", "-T4", "-oN", "-", target]
        return self._run_command(cmd, timeout=600)

    def service_scan(self, target: str, ports: str) -> ToolResult:
        """Detailed service version detection on specific ports."""
        cmd = ["nmap", "-sV", "-sC", "-p", ports, "-oN", "-", target]
        return self._run_command(cmd, timeout=300)

    def vuln_scan(self, target: str, ports: str = "") -> ToolResult:
        """Run NSE vulnerability scripts."""
        cmd = ["nmap", "--script", "vuln", "-sV"]
        if ports:
            cmd.extend(["-p", ports])
        cmd.extend(["-oN", "-", target])
        return self._run_command(cmd, timeout=600)

    def udp_scan(self, target: str) -> ToolResult:
        """UDP scan of top ports."""
        cmd = ["nmap", "-sU", "--top-ports", "100", "-T4", "-oN", "-", target]
        return self._run_command(cmd, timeout=300)

    def xml_scan(self, target: str, args: list[str] | None = None) -> ToolResult:
        """Scan with XML output for structured parsing."""
        with tempfile.NamedTemporaryFile(suffix=".xml", delete=False) as f:
            xml_path = f.name

        cmd = ["nmap", "-sV", "-sC", "-oX", xml_path]
        if args:
            cmd.extend(args)
        cmd.append(target)

        result = self._run_command(cmd, timeout=600)

        try:
            if os.path.exists(xml_path):
                tree = ET.parse(xml_path)
                root = tree.getroot()
                result.parsed_data = {"hosts": self._parse_xml(root).get("hosts", [])}
                os.unlink(xml_path)
        except Exception as e:
            result.stderr += f"\nXML parse error: {e}"

        return result

    def _parse_xml(self, root: ET.Element) -> dict:
        """Parse Nmap XML output into structured data."""
        hosts = []
        for host in root.findall(".//host"):
            host_data = {
                "addresses": [],
                "hostnames": [],
                "ports": [],
                "os": [],
            }
            for addr in host.findall(".//address"):
                host_data["addresses"].append({
                    "addr": addr.get("addr", ""),
                    "type": addr.get("addrtype", ""),
                })
            for hostname in host.findall(".//hostname"):
                host_data["hostnames"].append(hostname.get("name", ""))
            for port in host.findall(".//port"):
                state = port.find("state")
                service = port.find("service")
                port_data = {
                    "port": port.get("portid", ""),
                    "protocol": port.get("protocol", ""),
                    "state": state.get("state", "") if state is not None else "",
                    "service": service.get("name", "") if service is not None else "",
                    "version": service.get("version", "") if service is not None else "",
                    "product": service.get("product", "") if service is not None else "",
                }
                # Check for scripts
                scripts = []
                for script in port.findall(".//script"):
                    scripts.append({
                        "id": script.get("id", ""),
                        "output": script.get("output", ""),
                    })
                port_data["scripts"] = scripts
                host_data["ports"].append(port_data)
            hosts.append(host_data)
        return {"hosts": hosts}

    def custom_scan(self, target: str, args: str) -> ToolResult:
        """Run nmap with custom arguments."""
        cmd = ["nmap"] + args.split() + [target]
        return self._run_command(cmd, timeout=600)
