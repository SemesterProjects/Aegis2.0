package scanner

type SystemInfo struct {
	Hostname          string `json:"hostname"`
	OSVersion         string `json:"os_version"`
	OSBuild           string `json:"os_build"`
	Architecture      string `json:"architecture"`
	RAMBytes          uint64 `json:"ram_bytes"`
	SecureBootEnabled *bool  `json:"secure_boot_enabled"`
	Disks             []Disk `json:"disks"`
}

type Disk struct {
	DeviceID   string `json:"device_id"`
	VolumeName string `json:"volume_name"`
	SizeBytes  uint64 `json:"size_bytes"`
	FreeBytes  uint64 `json:"free_bytes"`
	Filesystem string `json:"filesystem"`
}

type LocalAccount struct {
	Name          string         `json:"name"`
	SID           string         `json:"sid"`
	Enabled       bool           `json:"enabled"`
	Domain        string         `json:"domain"`
	GroupNames    []string       `json:"group_names"`
	LockoutPolicy *LockoutPolicy `json:"lockout_policy,omitempty"`
}

type LockoutPolicy struct {
	Threshold string `json:"threshold"`
	Duration  string `json:"duration"`
	Window    string `json:"window"`
}

type ProcessRecord struct {
	PID         uint32    `json:"pid"`
	PPID        uint32    `json:"ppid"`
	Name        string    `json:"name"`
	Path        string    `json:"path"`
	CommandLine string    `json:"command_line"`
	User        string    `json:"user"`
	SHA256      string    `json:"sha256"`
	Signature   Signature `json:"signature"`
}

type Signature struct {
	Status string `json:"status"`
	Signer string `json:"signer"`
}

type Service struct {
	Name        string `json:"name"`
	DisplayName string `json:"display_name"`
	State       string `json:"state"`
	StartMode   string `json:"start_mode"`
	BinaryPath  string `json:"binary_path"`
	ServiceUser string `json:"service_user"`
	IsSigned    *bool  `json:"is_signed,omitempty"`
}

type StartupEntry struct {
	Name     string `json:"name"`
	Command  string `json:"command"`
	Location string `json:"location"`
	Source   string `json:"source"`
}

type ScheduledTask struct {
	Name   string `json:"name"`
	Path   string `json:"path"`
	State  string `json:"state"`
	Author string `json:"author"`
	Action string `json:"action"`
}

type NetworkInfo struct {
	TCPConnections []TCPConnection `json:"tcp_connections"`
	UDPListeners   []UDPListener   `json:"udp_listeners"`
	Interfaces     []InterfaceInfo `json:"interfaces"`
	DNSServers     []DNSServer     `json:"dns_servers"`
	Gateways       []Gateway       `json:"gateways"`
}

type TCPConnection struct {
	LocalAddress  string `json:"local_address"`
	LocalPort     uint16 `json:"local_port"`
	RemoteAddress string `json:"remote_address"`
	RemotePort    uint16 `json:"remote_port"`
	State         string `json:"state"`
	PID           uint32 `json:"pid"`
}

type UDPListener struct {
	LocalAddress string `json:"local_address"`
	LocalPort    uint16 `json:"local_port"`
	PID          uint32 `json:"pid"`
}

type InterfaceInfo struct {
	Name       string   `json:"name"`
	Addresses  []string `json:"addresses"`
	MACAddress string   `json:"mac_address"`
	Status     string   `json:"status"`
}

type DNSServer struct {
	Interface string   `json:"interface"`
	Addresses []string `json:"addresses"`
}

type Gateway struct {
	Interface string `json:"interface"`
	Address   string `json:"address"`
}

type SecurityInfo struct {
	Defender DefenderStatus    `json:"defender"`
	Firewall []FirewallProfile `json:"firewall_profiles"`
	UAC      UACStatus         `json:"uac"`
}

type DefenderStatus struct {
	Status             string `json:"status"`
	RealtimeProtection *bool  `json:"realtime_protection"`
	ReasonCode         string `json:"reason_code,omitempty"`
}

type FirewallProfile struct {
	Name    string `json:"name"`
	Enabled *bool  `json:"enabled"`
	Status  string `json:"status"`
}

type UACStatus struct {
	Level  string `json:"level"`
	Status string `json:"status"`
}
