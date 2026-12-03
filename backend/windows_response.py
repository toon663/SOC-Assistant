"""Real response actions on Windows machines, using only the Windows Firewall and PowerShell.

Off by default. With SOC_RESPONSE_MODE=windows, actions on the hosts listed in
SOC_RESPONSE_TARGETS (for example a lab VM) really run; every other host stays
simulated. The SOC server reaches a remote host with PowerShell remoting (WinRM),
as the current Windows user or as SOC_REMOTE_USER / SOC_REMOTE_PASSWORD.

Every action has an undo, and each records what the undo needs:

- isolate / release: Windows Firewall rules (group "SOC Assistant isolation") block
  all traffic except to and from the SOC server, so it can still release the host.
  A release script and written instructions are left on the host so isolation can
  also be undone by hand from its console.
- block / unblock an IP: Windows Firewall rules on the affected host.
- disable / enable an account: local Windows accounts; undo re-enables only an
  account that was enabled before.
- quarantine / restore a file: the file moves into a locked folder on the host
  (C:\\ProgramData\\SOCAssistant\\Quarantine\\<sha256>) with its original path and
  permissions recorded, and restore puts it back exactly.

Values from events (account names, paths, IPs) are passed to PowerShell as data in
an environment variable, never pasted into the script text.
"""

from __future__ import annotations

import base64
import ipaddress
import json
import os
import re
import socket
import subprocess
from typing import Any, Dict, Iterable, List, Optional

from integrations import IntegrationHub
from policy_engine import host_key

STATE_DIR = r"C:\ProgramData\SOCAssistant"
ISOLATION_GROUP = "SOC Assistant isolation"
BLOCK_GROUP = "SOC Assistant blocked addresses"
RELEASE_SCRIPT_PATH = STATE_DIR + r"\release-isolation.ps1"
INSTRUCTIONS_PATH = STATE_DIR + r"\HOW-TO-RELEASE-ISOLATION.txt"
SHA256_RE = re.compile(r"^[0-9A-Fa-f]{64}$")

# Runs on the SOC server: reads the parameters, then runs the action here or on the target.
WRAPPER = r"""
$ErrorActionPreference = 'Stop'
$p = $env:SOC_PARAMS | ConvertFrom-Json
$body = { param($p)
$ErrorActionPreference = 'Stop'
__BODY__
}
try {
    if ($p.remote) {
        $call = @{ ComputerName = $p.computer; ScriptBlock = $body; ArgumentList = @($p) }
        if ($env:SOC_REMOTE_USER) {
            $secure = ConvertTo-SecureString $env:SOC_REMOTE_PASSWORD -AsPlainText -Force
            $call.Credential = New-Object System.Management.Automation.PSCredential($env:SOC_REMOTE_USER, $secure)
        }
        $out = Invoke-Command @call
    } else {
        $out = & $body $p
    }
    Write-Output ([string](@($out)[-1]))
} catch {
    Write-Output (@{ status = 'failed'; error = $_.Exception.Message } | ConvertTo-Json -Compress)
}
"""

RELEASE_CORE = r"""
$dir = 'C:\ProgramData\SOCAssistant'
$statePath = Join-Path $dir 'isolation-state.json'
Get-NetFirewallRule -Group 'SOC Assistant isolation' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
if (Test-Path -LiteralPath $statePath) {
    $state = Get-Content -LiteralPath $statePath -Raw | ConvertFrom-Json
    foreach ($profile in $state.profiles) { Set-NetFirewallProfile -Name $profile.name -Enabled $profile.enabled }
    Remove-Item -LiteralPath $statePath
}
"""

# Left on an isolated host, so isolation can be undone by hand from its console.
RELEASE_SCRIPT = (
    "# Undo the SOC Assistant's network isolation of this machine. Run in PowerShell as Administrator.\n"
    "$ErrorActionPreference = 'Stop'\n"
    + RELEASE_CORE
    + "Write-Output 'Isolation released: the SOC Assistant firewall rules were removed and the firewall profiles restored.'\n"
)

ISOLATE = r"""
$dir = 'C:\ProgramData\SOCAssistant'
$group = 'SOC Assistant isolation'
New-Item -ItemType Directory -Force -Path $dir | Out-Null
$statePath = Join-Path $dir 'isolation-state.json'
if (-not (Test-Path -LiteralPath $statePath)) {
    $profiles = @(Get-NetFirewallProfile | ForEach-Object { @{ name = [string]$_.Name; enabled = [string]$_.Enabled } })
    @{ isolated_at = (Get-Date).ToUniversalTime().ToString('o'); profiles = $profiles; allowed = @($p.allow) } |
        ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $statePath -Encoding UTF8
}
Set-Content -LiteralPath (Join-Path $dir 'release-isolation.ps1') -Value $p.release_script -Encoding UTF8
Set-Content -LiteralPath (Join-Path $dir 'HOW-TO-RELEASE-ISOLATION.txt') -Value $p.instructions -Encoding UTF8
Get-NetFirewallRule -Group $group -ErrorAction SilentlyContinue | Remove-NetFirewallRule
New-NetFirewallRule -DisplayName 'SOC Assistant isolation - allow SOC server (in)' -Group $group -Direction Inbound -Action Allow -RemoteAddress @($p.allow) -Profile Any | Out-Null
New-NetFirewallRule -DisplayName 'SOC Assistant isolation - allow SOC server (out)' -Group $group -Direction Outbound -Action Allow -RemoteAddress @($p.allow) -Profile Any | Out-Null
New-NetFirewallRule -DisplayName 'SOC Assistant isolation - block everything else (in)' -Group $group -Direction Inbound -Action Block -RemoteAddress @($p.block) -Profile Any | Out-Null
New-NetFirewallRule -DisplayName 'SOC Assistant isolation - block everything else (out)' -Group $group -Direction Outbound -Action Block -RemoteAddress @($p.block) -Profile Any | Out-Null
Set-NetFirewallProfile -All -Enabled True
@{ action = 'isolate_endpoint'; target = $p.target; status = 'isolated'; allowed = @($p.allow);
   rules = @(Get-NetFirewallRule -Group $group | ForEach-Object { $_.DisplayName }) } | ConvertTo-Json -Compress
"""

RELEASE = RELEASE_CORE + r"""
@{ action = 'release_endpoint'; target = $p.target; status = 'released' } | ConvertTo-Json -Compress
"""

DISABLE_USER = r"""
if ($p.sid) { $user = Get-LocalUser -SID $p.sid } else { $user = Get-LocalUser -Name $p.name }
$was = [bool]$user.Enabled
if ($was) { Disable-LocalUser -SID $user.SID }
@{ action = 'disable_user'; target = $p.target; status = 'disabled'; account = [string]$user.Name; was_enabled = $was } | ConvertTo-Json -Compress
"""

ENABLE_USER = r"""
if ($p.sid) { $user = Get-LocalUser -SID $p.sid } else { $user = Get-LocalUser -Name $p.name }
if ($p.was_enabled) { Enable-LocalUser -SID $user.SID; $status = 'enabled' } else { $status = 'restored' }
@{ action = 'enable_user'; target = $p.target; status = $status } | ConvertTo-Json -Compress
"""

BLOCK_IP = r"""
$off = @(Get-NetFirewallProfile | Where-Object { [string]$_.Enabled -eq 'False' })
if ($off.Count) { throw ('Windows Firewall is turned off for: ' + (($off | ForEach-Object { $_.Name }) -join ', ')) }
$name = 'SOC Assistant block ' + $p.ip
Get-NetFirewallRule -DisplayName ($name + ' (*') -ErrorAction SilentlyContinue | Remove-NetFirewallRule
New-NetFirewallRule -DisplayName ($name + ' (in)') -Group 'SOC Assistant blocked addresses' -Direction Inbound -Action Block -RemoteAddress $p.ip -Profile Any | Out-Null
New-NetFirewallRule -DisplayName ($name + ' (out)') -Group 'SOC Assistant blocked addresses' -Direction Outbound -Action Block -RemoteAddress $p.ip -Profile Any | Out-Null
@{ action = 'block_ip'; target = $p.ip; status = 'blocked' } | ConvertTo-Json -Compress
"""

UNBLOCK_IP = r"""
Get-NetFirewallRule -DisplayName ('SOC Assistant block ' + $p.ip + ' (*') -ErrorAction SilentlyContinue | Remove-NetFirewallRule
@{ action = 'unblock_ip'; target = $p.ip; status = 'unblocked' } | ConvertTo-Json -Compress
"""

QUARANTINE = r"""
$src = $p.file
if (-not (Test-Path -LiteralPath $src -PathType Leaf)) { throw ('File not found: ' + $src) }
$hash = (Get-FileHash -LiteralPath $src -Algorithm SHA256).Hash
$dir = Join-Path 'C:\ProgramData\SOCAssistant\Quarantine' $hash
New-Item -ItemType Directory -Force -Path $dir | Out-Null
$sddl = (Get-Acl -LiteralPath $src).Sddl
$dest = Join-Path $dir ((Split-Path -Leaf $src) + '.quarantined')
Move-Item -LiteralPath $src -Destination $dest
@{ original_path = $src; sha256 = $hash; sddl = $sddl; stored_as = $dest; quarantined_at = (Get-Date).ToUniversalTime().ToString('o') } |
    ConvertTo-Json | Set-Content -LiteralPath (Join-Path $dir 'quarantine.json') -Encoding UTF8
& icacls.exe $dir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
@{ action = 'quarantine_file'; target = $src; status = 'quarantined'; sha256 = $hash; stored_as = $dest } | ConvertTo-Json -Compress
"""

RESTORE_FILE = r"""
$dir = Join-Path 'C:\ProgramData\SOCAssistant\Quarantine' $p.sha256
$meta = Get-Content -LiteralPath (Join-Path $dir 'quarantine.json') -Raw | ConvertFrom-Json
if (Test-Path -LiteralPath $meta.original_path) { throw ('Something already exists at ' + $meta.original_path + '; restore it by hand from ' + $meta.stored_as) }
Move-Item -LiteralPath $meta.stored_as -Destination $meta.original_path
$warning = $null
try {
    $acl = Get-Acl -LiteralPath $meta.original_path
    $acl.SetSecurityDescriptorSddlForm($meta.sddl)
    Set-Acl -LiteralPath $meta.original_path -AclObject $acl
} catch { $warning = 'File restored, but its original permissions could not be reapplied: ' + $_.Exception.Message }
Remove-Item -LiteralPath $dir -Recurse -Force
@{ action = 'restore_file'; target = $meta.original_path; status = 'restored'; warning = $warning } | ConvertTo-Json -Compress
"""

# Read-only connectivity and permission check.
CHECK = r"""
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
$admin = (New-Object Security.Principal.WindowsPrincipal $id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
@{ status = 'reachable'; computer = $env:COMPUTERNAME; user = $id.Name; administrator = $admin;
   firewall = @(Get-NetFirewallProfile | ForEach-Object { @{ name = [string]$_.Name; enabled = [string]$_.Enabled } });
   isolated = [bool](Get-NetFirewallRule -Group 'SOC Assistant isolation' -ErrorAction SilentlyContinue) } | ConvertTo-Json -Compress -Depth 4
"""

SCRIPTS = {"isolate": ISOLATE, "release": RELEASE, "disable_user": DISABLE_USER, "enable_user": ENABLE_USER,
           "block_ip": BLOCK_IP, "unblock_ip": UNBLOCK_IP, "quarantine": QUARANTINE, "restore_file": RESTORE_FILE, "check": CHECK}


def release_instructions(host: str, allowed: Iterable[str]) -> str:
    """How to undo an isolation by hand; shown on the dashboard and left on the isolated host."""
    return (
        f"{host} was isolated by the SOC Assistant using Windows Firewall rules in the group \"{ISOLATION_GROUP}\". "
        f"Only the SOC server ({', '.join(allowed)}) can still reach it.\n"
        "To undo the isolation from the SOC Assistant: reject the response in the dashboard (this runs the release remotely).\n"
        "To undo it by hand:\n"
        "  1. Open the machine's own console. For a VM, use the Hyper-V, VMware or VirtualBox console window, which works without a network.\n"
        "  2. Open PowerShell as Administrator.\n"
        f"  3. Run: powershell -ExecutionPolicy Bypass -File {RELEASE_SCRIPT_PATH}\n"
        "If that file is missing, run instead:\n"
        f"     Remove-NetFirewallRule -Group '{ISOLATION_GROUP}'\n"
        "Or open Windows Defender Firewall with Advanced Security (wf.msc) and delete the inbound and outbound rules "
        "named \"SOC Assistant isolation - ...\".\n"
        f"These instructions are also saved on the machine at {INSTRUCTIONS_PATH}."
    )


def blocked_ranges(allowed: Iterable[str]) -> List[str]:
    """Every remote address except the allowed ones and loopback, as firewall address ranges."""
    ranges = []
    for version, top, loopback in ((4, 2**32 - 1, (int(ipaddress.ip_address("127.0.0.0")), int(ipaddress.ip_address("127.255.255.255")))),
                                   (6, 2**128 - 1, (1, 1))):
        holes = sorted([loopback] + [(int(a), int(a)) for a in map(ipaddress.ip_address, allowed) if a.version == version])
        start = 0
        for low, high in holes:
            if low > start:
                ranges.append(f"{ipaddress.ip_address(start) if version == 4 else ipaddress.IPv6Address(start)}-"
                              f"{ipaddress.ip_address(low - 1) if version == 4 else ipaddress.IPv6Address(low - 1)}")
            start = max(start, high + 1)
        if start <= top:
            first = ipaddress.IPv4Address(start) if version == 4 else ipaddress.IPv6Address(start)
            last = ipaddress.IPv4Address(top) if version == 4 else ipaddress.IPv6Address(top)
            ranges.append(f"{first}-{last}")
    return ranges


def local_names() -> set:
    return {host_key(name) for name in ("localhost", "127.0.0.1", socket.gethostname(), socket.getfqdn()) if name}


def parse_account(user: str, host: str) -> Dict[str, str]:
    """A local account on the target: SID, NAME or HOST\\NAME. Domain accounts are refused."""
    value = user.strip()
    if re.match(r"^S-1-5-21-[\d-]+$", value, re.I):
        return {"sid": value}
    if "@" in value:
        raise ValueError(f"{value} is a domain account; only local accounts on the machine can be disabled")
    if "\\" in value:
        domain, name = value.rsplit("\\", 1)
        if host_key(domain) not in {host_key(host), "."}:
            raise ValueError(f"{value} is a domain account; only local accounts on the machine can be disabled")
        value = name
    if not value:
        raise ValueError("no account name")
    return {"name": value}


class PowerShellRunner:
    """Runs one action script, here or on a remote host, and returns its JSON result."""

    def __init__(self, timeout: int = 90):
        self.timeout = timeout

    def run(self, body: str, params: Dict[str, Any], computer: str, remote: bool) -> Dict[str, Any]:
        if os.name != "nt":
            return {"status": "failed", "error": "real Windows responses need the backend to run on Windows"}
        script = WRAPPER.replace("__BODY__", body)
        encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
        env = {**os.environ, "SOC_PARAMS": json.dumps({**params, "computer": computer, "remote": remote})}
        try:
            proc = subprocess.run(
                ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encoded],
                capture_output=True, text=True, timeout=self.timeout, env=env,
            )
        except subprocess.TimeoutExpired:
            return {"status": "failed", "error": f"no answer from {computer} within {self.timeout} seconds"}
        lines = [line for line in proc.stdout.splitlines() if line.strip()]
        try:
            return json.loads(lines[-1])
        except (IndexError, ValueError):
            return {"status": "failed", "error": (proc.stderr or proc.stdout or "no output").strip()[:500]}


class WindowsResponseHub(IntegrationHub):
    """Real actions on the listed hosts; every other host keeps the simulated connectors."""

    def __init__(self, targets: Iterable[str], soc_addresses: Iterable[str] = (), runner: Optional[PowerShellRunner] = None):
        super().__init__()
        self.targets = {host_key(t) for t in targets if t.strip()}
        self.soc_addresses = [a.strip() for a in soc_addresses if a.strip()]
        self.runner = runner or PowerShellRunner()

    def is_real(self, host: Optional[str]) -> bool:
        return bool(host) and host_key(str(host)) in self.targets

    def status(self) -> Dict[str, Any]:
        return {"mode": "windows", "targets": sorted(self.targets), "soc_addresses": self.soc_addresses or "detected per target"}

    def check(self, host: str) -> Dict[str, Any]:
        if not self.is_real(host):
            return {"status": "refused", "error": f"{host} is not in SOC_RESPONSE_TARGETS"}
        return self._call("check", {}, host)

    def addresses_for(self, host: str) -> List[str]:
        """The SOC server's addresses that must stay allowed when the host is isolated."""
        if self.soc_addresses:
            return list(self.soc_addresses)
        target = socket.gethostbyname(host)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.connect((target, 5985))  # no packet is sent; this only picks the outgoing interface
            return [probe.getsockname()[0]]

    def _call(self, script: str, params: Dict[str, Any], host: str) -> Dict[str, Any]:
        result = self.runner.run(SCRIPTS[script], params, str(host), remote=host_key(str(host)) not in local_names())
        return {**result, "connector": "windows", "host": host}

    @staticmethod
    def _simulated(result: Dict[str, Any]) -> Dict[str, Any]:
        return {**result, "connector": "simulated", "note": "simulated: the host is not in SOC_RESPONSE_TARGETS"}

    def isolate_endpoint(self, host=None, **_):
        if not self.is_real(host):
            return self._simulated(super().isolate_endpoint(host))
        try:
            allow = self.addresses_for(host)
        except OSError as exc:
            return {"action": "isolate_endpoint", "target": host, "status": "failed", "connector": "windows",
                    "error": f"could not work out which SOC server address must stay allowed ({exc}); set SOC_SERVER_ADDRESSES"}
        instructions = release_instructions(host, allow)
        result = self._call("isolate", {"target": host, "allow": allow, "block": blocked_ranges(allow),
                                        "release_script": RELEASE_SCRIPT, "instructions": instructions}, host)
        return {**result, "manual_revert": instructions}

    def release_endpoint(self, host=None, record=None, **_):
        if not self.is_real(host):
            return self._simulated(super().release_endpoint(host))
        return self._call("release", {"target": host}, host)

    def disable_user(self, user=None, host=None, **_):
        if not self.is_real(host):
            return self._simulated(super().disable_user(user))
        try:
            account = parse_account(str(user or ""), str(host))
        except ValueError as exc:
            return {"action": "disable_user", "target": user, "status": "failed", "connector": "windows", "error": str(exc)}
        return self._call("disable_user", {"target": user, **account}, host)

    def enable_user(self, user=None, host=None, record=None, **_):
        if not self.is_real(host):
            return self._simulated(super().enable_user(user))
        account = parse_account(str(user or ""), str(host))
        was_enabled = bool((record or {}).get("was_enabled", True))
        return self._call("enable_user", {"target": user, "was_enabled": was_enabled, **account}, host)

    def block_ip(self, source_ip=None, host=None, **_):
        if not self.is_real(host):
            return self._simulated(super().block_ip(source_ip))
        try:
            address = ipaddress.ip_address(str(source_ip))
        except ValueError:
            return {"action": "block_ip", "target": source_ip, "status": "failed", "connector": "windows", "error": "not an IP address"}
        try:
            protected = set(self.addresses_for(host))
        except OSError as exc:
            return {"action": "block_ip", "target": source_ip, "status": "failed", "connector": "windows",
                    "error": f"could not work out the SOC server address to keep reachable ({exc}); set SOC_SERVER_ADDRESSES"}
        if address.is_loopback or str(address) in protected:
            return {"action": "block_ip", "target": source_ip, "status": "failed", "connector": "windows",
                    "error": "refused: blocking this address would cut off the SOC server or the machine itself"}
        return self._call("block_ip", {"ip": str(address)}, host)

    def unblock_ip(self, source_ip=None, host=None, record=None, **_):
        if not self.is_real(host):
            return self._simulated(super().unblock_ip(source_ip))
        return self._call("unblock_ip", {"ip": str(ipaddress.ip_address(str(source_ip)))}, host)

    def quarantine_file(self, host=None, file=None, **_):
        if not self.is_real(host):
            return self._simulated(super().quarantine_file(host, file))
        path = str(file or "")
        if not re.match(r"^[A-Za-z]:\\", path) or "programdata\\socassistant" in path.lower():
            return {"action": "quarantine_file", "target": file, "status": "failed", "connector": "windows",
                    "error": "only a full local path outside the SOC Assistant's own folder can be quarantined"}
        return self._call("quarantine", {"file": path}, host)

    def restore_file(self, host=None, file=None, record=None, **_):
        if not self.is_real(host):
            return self._simulated(super().restore_file(host, file))
        sha256 = str((record or {}).get("sha256", ""))
        if not SHA256_RE.match(sha256):
            return {"action": "restore_file", "target": file, "status": "failed", "connector": "windows",
                    "error": "the quarantine record has no file hash; restore it by hand from C:\\ProgramData\\SOCAssistant\\Quarantine"}
        return self._call("restore_file", {"sha256": sha256}, host)
