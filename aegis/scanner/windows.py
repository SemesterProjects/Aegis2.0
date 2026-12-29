"""Windows PowerShell/CIM provider adapter for baseline scanning."""

from __future__ import annotations

import json
import subprocess
from typing import Any

from aegis.scanner.models import (
    LocalAccount,
    NetworkInfo,
    ProcessRecord,
    ScheduledTask,
    SecurityInfo,
    Service,
    StartupEntry,
    SystemInfo,
)
from aegis.scanner.scanner import PermissionDeniedError


class PowerShellProvider:
    """Collects Windows baseline posture via read-only PowerShell/CIM scripts."""

    def __init__(self, executable: str = "powershell.exe") -> None:
        self.executable = executable

    def _run_json(self, script: str, timeout: float | None = None) -> Any:
        proc = subprocess.run(
            [
                self.executable,
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                script,
            ],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        if proc.returncode != 0:
            text = (proc.stderr or "").strip()
            lower = text.lower()
            if (
                "access is denied" in lower
                or "permission" in lower
                or "unauthorized" in lower
                or "not authorized" in lower
            ):
                raise PermissionDeniedError("PowerShell collection", text)
            if not text:
                text = f"exit code {proc.returncode}"
            raise RuntimeError(f"PowerShell collection failed: {text}")
        raw = (proc.stdout or "").strip()
        if not raw:
            raise RuntimeError("PowerShell returned no JSON")
        try:
            return json.loads(raw)
        except json.JSONDecodeError as exc:
            raise RuntimeError(f"decode PowerShell JSON: {exc}") from exc

    def system_info(self) -> SystemInfo:
        script = r"""
$os = Get-CimInstance Win32_OperatingSystem
$cs = Get-CimInstance Win32_ComputerSystem
$secureBoot = $null
try { $secureBoot = [bool](Confirm-SecureBootUEFI) } catch {}
$data = [PSCustomObject]@{
  hostname=$env:COMPUTERNAME
  os_version=$os.Caption
  os_build=$os.BuildNumber
  architecture=$os.OSArchitecture
  ram_bytes=[uint64]$cs.TotalPhysicalMemory
  secure_boot_enabled=$secureBoot
  disks=(Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" | ForEach-Object {
    [PSCustomObject]@{device_id=$_.DeviceID;volume_name=$_.VolumeName;size_bytes=[uint64]$_.Size;free_bytes=[uint64]$_.FreeSpace;filesystem=$_.FileSystem}
  })
}
$data | ConvertTo-Json -Depth 6 -Compress"""
        return SystemInfo.from_dict(self._run_json(script))

    def local_accounts(self) -> list[LocalAccount]:
        script = r"""
$lockoutThreshold=$null; $lockoutDuration=$null; $lockoutWindow=$null
try {
  $net = (net accounts 2>$null) | Out-String
  if ($net -match 'Lockout threshold:\s*(.+)' ) { $lockoutThreshold=$Matches[1].Trim() }
  if ($net -match 'Lockout duration \(minutes\):\s*(.+)' ) { $lockoutDuration=$Matches[1].Trim() }
  if ($net -match 'Lockout observation window \(minutes\):\s*(.+)' ) { $lockoutWindow=$Matches[1].Trim() }
} catch {}
$policy=$null
if ($lockoutThreshold -or $lockoutDuration -or $lockoutWindow) {
  $policy=[PSCustomObject]@{threshold=$lockoutThreshold;duration=$lockoutDuration;window=$lockoutWindow}
}
$accounts=@(
  Get-CimInstance Win32_UserAccount -Filter "LocalAccount=True" | ForEach-Object {
    $account=$_
    $groups=@(
      Get-CimInstance Win32_GroupUser | Where-Object { $_.PartComponent.SID -eq $account.SID } |
      ForEach-Object { $_.GroupComponent.Name }
    )
    [PSCustomObject]@{
      name=$account.Name
      sid=$account.SID
      enabled=(-not [bool]$account.Disabled)
      domain=$account.Domain
      group_names=$groups
      lockout_policy=$policy
    }
  }
)
@($accounts) | ConvertTo-Json -Depth 6 -Compress"""
        data = self._run_json(script)
        if not isinstance(data, list):
            data = [data] if data else []
        return [LocalAccount.from_dict(item) for item in data]

    def processes(self) -> list[ProcessRecord]:
        script = r"""
$processes=@(
  Get-CimInstance Win32_Process | ForEach-Object {
    $proc=$_
    $owner=$null
    try { $ownerInfo=$proc.GetOwner(); if ($ownerInfo.Domain) { $owner=$ownerInfo.Domain+'\'+$ownerInfo.User } elseif ($ownerInfo.User) { $owner=$ownerInfo.User } } catch {}
    $hash=''
    $signatureStatus='UNAVAILABLE'
    $signer=''
    if ($proc.ExecutablePath) {
      try { $hash=(Get-FileHash -LiteralPath $proc.ExecutablePath -Algorithm SHA256 -ErrorAction Stop).Hash.ToLower() } catch {}
      try {
        $sig=Get-AuthenticodeSignature -LiteralPath $proc.ExecutablePath -ErrorAction Stop
        $signatureStatus=$sig.Status.ToString()
        if ($sig.SignerCertificate) { $signer=$sig.SignerCertificate.Subject }
      } catch {}
    }
    [PSCustomObject]@{
      pid=[uint32]$proc.ProcessId
      ppid=[uint32]$proc.ParentProcessId
      name=$proc.Name
      path=$proc.ExecutablePath
      command_line=$proc.CommandLine
      user=$owner
      sha256=$hash
      signature=[PSCustomObject]@{status=$signatureStatus;signer=$signer}
    }
  }
)
@($processes) | ConvertTo-Json -Depth 6 -Compress"""
        data = self._run_json(script)
        if not isinstance(data, list):
            data = [data] if data else []
        records = [ProcessRecord.from_dict(item) for item in data]
        for rec in records:
            rec.command_line = rec.command_line.strip()
        return records

    def services_and_startup(
        self,
    ) -> tuple[list[Service], list[StartupEntry], list[ScheduledTask]]:
        script = r"""
$services=@(
  Get-CimInstance Win32_Service | ForEach-Object {
    [PSCustomObject]@{name=$_.Name;display_name=$_.DisplayName;state=$_.State;start_mode=$_.StartMode;binary_path=$_.PathName;service_user=$_.StartName}
  }
)
$startup=@(
  'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run',
  'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
  'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run',
  'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce'
  | ForEach-Object {
    $location=$_
    try {
      Get-ItemProperty $location -ErrorAction Stop | Get-Member -MemberType NoteProperty |
      ForEach-Object {
        $name=$_.Name
        [PSCustomObject]@{name=$name;command=(Get-ItemPropertyValue $location $name);location=$location;source='REGISTRY'}
      }
    } catch {}
  }
)
$tasks=@(
  try {
    Get-ScheduledTask -ErrorAction Stop | ForEach-Object {
      $task=$_
      $action=($task.Actions | ForEach-Object { $_.Execute+' '+$_.Arguments }) -join ';'
      [PSCustomObject]@{name=$task.TaskName;path=$task.TaskPath;state=$task.State.ToString();author=$task.Author;action=$action}
    }
  } catch {}
)
[PSCustomObject]@{services=$services;startup_entries=$startup;scheduled_tasks=$tasks} | ConvertTo-Json -Depth 8 -Compress"""
        data = self._run_json(script)
        services = [Service.from_dict(item) for item in (data.get("services") or [])]
        startup = [StartupEntry(**item) for item in (data.get("startup_entries") or [])]
        tasks = [ScheduledTask(**item) for item in (data.get("scheduled_tasks") or [])]
        return services, startup, tasks

    def network(self) -> NetworkInfo:
        script = r"""
$tcp=@(
  Get-NetTCPConnection -ErrorAction Stop | ForEach-Object {
    [PSCustomObject]@{local_address=$_.LocalAddress;local_port=[uint16]$_.LocalPort;remote_address=$_.RemoteAddress;remote_port=[uint16]$_.RemotePort;state=$_.State.ToString();pid=[uint32]$_.OwningProcess}
  }
)
$udp=@(
  Get-NetUDPEndpoint -ErrorAction Stop | ForEach-Object {
    [PSCustomObject]@{local_address=$_.LocalAddress;local_port=[uint16]$_.LocalPort;pid=[uint32]$_.OwningProcess}
  }
)
$interfaces=@(
  Get-NetAdapter -ErrorAction Stop | ForEach-Object {
    $adapter=$_
    $addresses=@(Get-NetIPAddress -InterfaceIndex $adapter.ifIndex -ErrorAction SilentlyContinue | ForEach-Object {$_.IPAddress})
    [PSCustomObject]@{name=$adapter.Name;addresses=$addresses;mac_address=$adapter.MacAddress;status=$adapter.Status.ToString()}
  }
)
$dns=@(
  Get-DnsClientServerAddress -ErrorAction Stop | ForEach-Object {
    [PSCustomObject]@{interface=$_.InterfaceAlias;addresses=@($_.ServerAddresses)}
  }
)
$gateways=@(
  Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction Stop | ForEach-Object {
    [PSCustomObject]@{interface=$_.InterfaceAlias;address=$_.NextHop}
  }
)
[PSCustomObject]@{tcp_connections=$tcp;udp_listeners=$udp;interfaces=$interfaces;dns_servers=$dns;gateways=$gateways} | ConvertTo-Json -Depth 8 -Compress"""
        return NetworkInfo.from_dict(self._run_json(script))

    def security(self) -> SecurityInfo:
        script = r"""
$defender=[PSCustomObject]@{status='UNAVAILABLE';realtime_protection=$null}
try {
  $mp=Get-MpComputerStatus -ErrorAction Stop
  $defender=[PSCustomObject]@{status='OK';realtime_protection=[bool]$mp.RealTimeProtectionEnabled}
} catch {
  $msg=$_.Exception.Message
  $defender=[PSCustomObject]@{status='PERMISSION_DENIED';realtime_protection=$null;reason_code='PERMISSION_DENIED'}
  if ($msg -notmatch 'access|permission|authorized') { $defender=[PSCustomObject]@{status='UNAVAILABLE';realtime_protection=$null;reason_code='COLLECTION_UNAVAILABLE'} }
}
$firewall=@(
  Get-NetFirewallProfile -ErrorAction Stop | ForEach-Object {
    [PSCustomObject]@{name=$_.Name;enabled=[bool]$_.Enabled;status='OK'}
  }
)
$uacLevel='UNKNOWN'; $uacStatus='OK'
try {
  $prompt=Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name ConsentPromptBehaviorAdmin -ErrorAction Stop
  $secureDesktop=Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name PromptOnSecureDesktop -ErrorAction Stop
  if ([int]$prompt.ConsentPromptBehaviorAdmin -ge 2 -and [int]$secureDesktop.PromptOnSecureDesktop -eq 1) { $uacLevel='ALWAYS_NOTIFY' }
  elseif ([int]$prompt.ConsentPromptBehaviorAdmin -ge 2) { $uacLevel='NOTIFY_ON_APP_CHANGES' }
  elseif ([int]$prompt.ConsentPromptBehaviorAdmin -eq 1) { $uacLevel='NOTIFY_ON_APP_CHANGES_WITHOUT_DIM' }
  else { $uacLevel='NEVER_NOTIFY' }
} catch { $uacStatus='UNAVAILABLE' }
[PSCustomObject]@{
  defender=$defender
  firewall_profiles=$firewall
  uac=[PSCustomObject]@{level=$uacLevel;status=$uacStatus}
} | ConvertTo-Json -Depth 8 -Compress"""
        return SecurityInfo.from_dict(self._run_json(script))


def new_windows_provider() -> PowerShellProvider:
    return PowerShellProvider()
