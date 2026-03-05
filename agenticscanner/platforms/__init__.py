"""
Bug Bounty Platform Integrations — HackerOne & BugCrowd APIs.
"""
from agenticscanner.platforms.hackerone import HackerOneAPI
from agenticscanner.platforms.bugcrowd import BugCrowdAPI
from agenticscanner.platforms.scope_resolver import BountyScopeResolver
from agenticscanner.platforms.report_submitter import ReportSubmitter

__all__ = ["HackerOneAPI", "BugCrowdAPI", "BountyScopeResolver", "ReportSubmitter"]
