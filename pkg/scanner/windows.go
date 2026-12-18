package scanner

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"
)

type PowerShellProvider struct {
	Executable string
}

func NewWindowsProvider() *PowerShellProvider {
	return &PowerShellProvider{Executable: "powershell.exe"}
}

func (p *PowerShellProvider) runJSON(ctx context.Context, script string, destination any) error {
	cmd := exec.CommandContext(ctx, p.Executable, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script)
	var stdout bytes.Buffer
	var stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		text := strings.TrimSpace(stderr.String())
		lower := strings.ToLower(text)
		if strings.Contains(lower, "access is denied") ||
			strings.Contains(lower, "permission") ||
			strings.Contains(lower, "unauthorized") ||
			strings.Contains(lower, "not authorized") {
			return &PermissionError{Operation: "PowerShell collection", Err: fmt.Errorf("%s", text)}
		}
		if text == "" {
			text = err.Error()
		}
		return fmt.Errorf("PowerShell collection failed: %s", text)
	}
	raw := bytes.TrimSpace(stdout.Bytes())
	if len(raw) == 0 {
		return fmt.Errorf("PowerShell returned no JSON")
	}
	if err := json.Unmarshal(raw, destination); err != nil {
		return fmt.Errorf("decode PowerShell JSON: %w", err)
	}
	return nil
}

func (p *PowerShellProvider) SystemInfo(ctx context.Context) (SystemInfo, error) {
	script := `
$os = Get-CimInstance Win32_OperatingSystem
$cs = Get-CimInstance Win32_ComputerSystem
$secureBoot = $null
try { $secureBoot = [bool](Confirm-SecureBootUEFI) } catch {}
$disks = @(
  Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" | ForEach-Object {
    [PSCustomObject]@{
      device_id=$_.DeviceID
      volume_name=$_.VolumeName
      size_bytes=[uint64]$_.Size
      free_bytes=[uint64]$_.FreeSpace
      filesystem=$_.FileSystem
    }
  }
) | ConvertTo-Json -Depth 5 -Compress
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
$data | ConvertTo-Json -Depth 6 -Compress`
	var info SystemInfo
	if err := p.runJSON(ctx, script, &info); err != nil {
		return info, err
	}
	return info, nil
}

func (p *PowerShellProvider) LocalAccounts(ctx context.Context) ([]LocalAccount, error) {
	script := `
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
@($accounts) | ConvertTo-Json -Depth 6 -Compress`
	var accounts []LocalAccount
	if err := p.runJSON(ctx, script, &accounts); err != nil {
		return nil, err
	}
	return accounts, nil
}

func (p *PowerShellProvider) Processes(ctx context.Context) ([]ProcessRecord, error) {
	script := `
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
@($processes) | ConvertTo-Json -Depth 6 -Compress`
	var processes []ProcessRecord
	if err := p.runJSON(ctx, script, &processes); err != nil {
		return nil, err
	}
	for i := range processes {
		processes[i].CommandLine = strings.TrimSpace(processes[i].CommandLine)
	}
	return processes, nil
}

func (p *PowerShellProvider) ServicesAndStartup(ctx context.Context) ([]Service, []StartupEntry, []ScheduledTask, error) {
	script := `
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
[PSCustomObject]@{services=$services;startup_entries=$startup;scheduled_tasks=$tasks} | ConvertTo-Json -Depth 8 -Compress`
	var result struct {
		Services       []Service       `json:"services"`
		StartupEntries []StartupEntry  `json:"startup_entries"`
		ScheduledTasks []ScheduledTask `json:"scheduled_tasks"`
	}
	if err := p.runJSON(ctx, script, &result); err != nil {
		return nil, nil, nil, err
	}
	return result.Services, result.StartupEntries, result.ScheduledTasks, nil
}

func (p *PowerShellProvider) Network(ctx context.Context) (NetworkInfo, error) {
	script := `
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
[PSCustomObject]@{tcp_connections=$tcp;udp_listeners=$udp;interfaces=$interfaces;dns_servers=$dns;gateways=$gateways} | ConvertTo-Json -Depth 8 -Compress`
	var info NetworkInfo
	if err := p.runJSON(ctx, script, &info); err != nil {
		return info, err
	}
	return info, nil
}

func (p *PowerShellProvider) Security(ctx context.Context) (SecurityInfo, error) {
	script := `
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
} | ConvertTo-Json -Depth 8 -Compress`
	var info SecurityInfo
	if err := p.runJSON(ctx, script, &info); err != nil {
		return info, err
	}
	return info, nil
}
