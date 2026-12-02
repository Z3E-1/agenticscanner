"""Saved command output only; no SSH, subprocess or network execution."""

from dataclasses import FrozenInstanceError
import json

import pytest

from agenticscanner.infra.runner_profiles import (
    SUPPORTED_PROFILES, SUPPORTED_TOOLS, build_preflight_plan,
    build_preflight_report, get_runner_profile,
)


def observation(stdout, code=0):
    return {"stdout": stdout, "exit_code": code}


@pytest.mark.parametrize("profile", SUPPORTED_PROFILES)
def test_plan_is_fixed_immutable_metadata_only(profile):
    plan = build_preflight_plan(profile)
    assert len(plan) == 2 + 2 * len(SUPPORTED_TOOLS)
    assert plan[0].command == "cat /etc/os-release"
    assert plan[1].command == "uname -m"
    assert all(check.to_dict()["read_only"] for check in plan)
    with pytest.raises(FrozenInstanceError):
        plan[0].command = "changed"
    assert json.loads(json.dumps(get_runner_profile(profile).to_dict()))["transport"] == "ssh"
    assert get_runner_profile(profile).to_dict()["vmware_api_supported"] is False


@pytest.mark.parametrize("tools", [["curl; touch /tmp/x"], ["unknown"], ["curl", "curl"], "curl"])
def test_plan_refuses_arbitrary_commands_and_duplicate_selection(tools):
    with pytest.raises(ValueError):
        build_preflight_plan("kali", tools)


def test_unknown_profile_rejected():
    with pytest.raises(ValueError):
        build_preflight_plan("blackarch; whoami")


def test_valid_saved_kali_inventory_reports_observation_only():
    report = build_preflight_report("kali", {
        "os_release": observation('ID=kali\nID_LIKE=debian\nVERSION_ID="2026.4"\n'),
        "architecture": observation("x86_64\n"),
        "tool:curl:path": observation("/usr/bin/curl\n"),
        "tool:curl:version": observation("curl 8.12.1 (x86_64-pc-linux-gnu) libcurl/8.12.1\n"),
        "tool:nmap:path": observation("", 1),
    }, ["curl", "nmap"])
    assert report["distribution"] == {"id": "kali", "id_like": ["debian"], "version_id": "2026.4", "status": "match"}
    assert report["architecture"] == "x86_64"
    assert report["tools"][0]["version"] == "8.12.1"
    assert report["missing_tools"] == ["nmap"]
    assert report["unobserved_checks"] == ["tool:nmap:version"]
    assert report["compatibility_validated"] is False
    assert report["lab_verified"] is False
    assert all(tool["compatibility"] == "not_validated" for tool in report["tools"])
    json.dumps(report)


@pytest.mark.parametrize("profile,distro,status", [
    ("blackarch", "blackarch", "match"), ("blackarch", "arch", "mismatch"),
    ("kali", "blackarch", "mismatch"), ("generic-ssh", "arch", "generic"),
])
def test_exact_distro_id_not_id_like_is_profile_evidence(profile, distro, status):
    report = build_preflight_report(profile, {"os_release": observation(f"ID={distro}\nID_LIKE=blackarch\n")}, [])
    assert report["distribution"]["status"] == status


@pytest.mark.parametrize("output", [
    'ID="kali', "ID=kali\nID=blackarch", "ID=$(touch /tmp/proof)",
    "ID=kali\nVERSION_ID=$(whoami)", "ID=kali;echo", "ID=kali\nID_LIKE='arch;whoami'",
])
def test_invalid_os_release_is_unknown_and_never_evaluated(output):
    assert build_preflight_report("kali", {"os_release": observation(output)}, [])["distribution"]["status"] == "unknown"


def test_empty_observations_are_unknown_not_missing_or_validated():
    report = build_preflight_report("kali", {}, ["curl"])
    assert report["distribution"]["status"] == "unknown"
    assert report["unknown_tools"] == ["curl"]
    assert report["missing_tools"] == []
    assert report["tools"][0]["version_status"] == "unknown"


@pytest.mark.parametrize("path,code", [("", 0), ("curl is aliased to malicious", 0), ("/tmp/x\n/usr/bin/curl", 0), ("/usr/bin/curl", 2)])
def test_ambiguous_tool_path_or_errors_are_unknown(path, code):
    report = build_preflight_report("kali", {"tool:curl:path": observation(path, code)}, ["curl"])
    assert report["tools"][0]["availability"] == "unknown"
    assert report["tools"][0]["path"] is None


@pytest.mark.parametrize("tool,output,version", [
    ("curl", "curl 8.12.1 libcurl/8.12.1", "8.12.1"),
    ("nmap", "Nmap version 7.95 ( https://nmap.org )", "7.95"),
    ("sqlmap", "1.9.1#stable", "1.9.1#stable"),
    ("nuclei", "[INF] Current Nuclei Engine Version: v3.4.2", "3.4.2"),
    ("whatweb", "WhatWeb version 0.5.5", "0.5.5"),
    ("nikto", "Nikto v2.5.0", "2.5.0"),
])
def test_tool_specific_version_formats(tool, output, version):
    report = build_preflight_report("kali", {
        f"tool:{tool}:path": observation(f"/usr/bin/{tool}"),
        f"tool:{tool}:version": observation(output),
    }, [tool])
    assert report["tools"][0]["version"] == version


@pytest.mark.parametrize("output,code", [("warning year 2026 version 7.95", 0), ("curl 8.1\ncurl 8.2", 0), ("curl 8.1", 1)])
def test_unknown_or_failed_version_never_claims_compatibility(output, code):
    tool = build_preflight_report("kali", {
        "tool:curl:path": observation("/usr/bin/curl"),
        "tool:curl:version": observation(output, code),
    }, ["curl"])["tools"][0]
    assert tool["availability"] == "available"
    assert tool["version_status"] == "unknown"
    assert tool["compatibility"] == "not_validated"


@pytest.mark.parametrize("observations", [
    [], {"arbitrary": observation("x")}, {"os_release": "text"},
    {"os_release": {"stdout": "ID=kali"}},
    {"os_release": {"stdout": "ID=kali", "exit_code": True}},
    {"os_release": observation("x" * 65537)},
    {"os_release": observation("\x00")},
    {"os_release": observation("", 256)},
    {"os_release": {"stdout": "ID=kali", "exit_code": 0, "password": "do not echo"}},
])
def test_invalid_observation_contract_rejected(observations):
    with pytest.raises(ValueError):
        build_preflight_report("kali", observations)
