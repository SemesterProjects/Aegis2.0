package scanner

import "context"

type Provider interface {
	SystemInfo(context.Context) (SystemInfo, error)
	LocalAccounts(context.Context) ([]LocalAccount, error)
	Processes(context.Context) ([]ProcessRecord, error)
	ServicesAndStartup(context.Context) ([]Service, []StartupEntry, []ScheduledTask, error)
	Network(context.Context) (NetworkInfo, error)
	Security(context.Context) (SecurityInfo, error)
}
