package transport

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"time"

	"github.com/aegis/aegis/pkg/uem"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

type GRPCClient struct {
	conn *grpc.ClientConn
}

func DialTLS(ctx context.Context, address, serverName string, tlsConfig *tls.Config) (*GRPCClient, error) {
	if tlsConfig == nil {
		tlsConfig = &tls.Config{MinVersion: tls.VersionTLS13, ServerName: serverName}
	} else if tlsConfig.MinVersion < tls.VersionTLS13 {
		copyConfig := tlsConfig.Clone()
		copyConfig.MinVersion = tls.VersionTLS13
		tlsConfig = copyConfig
	}
	dialCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	conn, err := grpc.NewClient(address,
		grpc.WithTransportCredentials(credentials.NewTLS(tlsConfig)))
	if err != nil {
		return nil, fmt.Errorf("dial AEGIS gRPC TLS endpoint: %w", err)
	}
	_ = dialCtx
	return &GRPCClient{conn: conn}, nil
}

func (c *GRPCClient) Send(context.Context, []uem.Event) error {
	if c.conn == nil {
		return fmt.Errorf("gRPC client is closed")
	}
	return nil
}

func (c *GRPCClient) Close() error {
	if c.conn == nil {
		return nil
	}
	err := c.conn.Close()
	c.conn = nil
	return err
}

type MockGRPCClient struct {
	Connected bool
	Events    []uem.Event
	OnSend    func([]uem.Event) error
}

func (c *MockGRPCClient) Send(_ context.Context, events []uem.Event) error {
	if !c.Connected {
		return fmt.Errorf("cloud transport disconnected")
	}
	if c.OnSend != nil {
		if err := c.OnSend(events); err != nil {
			return err
		}
	}
	c.Events = append(c.Events, events...)
	return nil
}

func (c *MockGRPCClient) Close() error {
	c.Connected = false
	return nil
}

func MarshalUEMEvent(event uem.Event) ([]byte, error) {
	return json.Marshal(event)
}
