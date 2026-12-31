package transport

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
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
		tlsConfig = &tls.Config{}
	} else {
		copyConfig := tlsConfig.Clone()
		tlsConfig = copyConfig
	}
	if tlsConfig.MinVersion < tls.VersionTLS13 {
		tlsConfig.MinVersion = tls.VersionTLS13
	}
	if tlsConfig.ServerName == "" {
		tlsConfig.ServerName = serverName
	}
	dialCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	conn, err := grpc.DialContext(
		dialCtx,
		address,
		grpc.WithTransportCredentials(credentials.NewTLS(tlsConfig)),
		grpc.WithBlock(),
	)
	if err != nil {
		return nil, fmt.Errorf("dial AEGIS gRPC TLS endpoint: %w", err)
	}
	return &GRPCClient{conn: conn}, nil
}

func (c *GRPCClient) Send(context.Context, []uem.Event) error {
	if c.conn == nil {
		return fmt.Errorf("gRPC client is closed")
	}
	return errors.New("gRPC UEM event streaming is not implemented")
}

func (c *GRPCClient) Close() error {
	if c.conn == nil {
		return nil
	}
	err := c.conn.Close()
	c.conn = nil
	return err
}

func MarshalUEMEvent(event uem.Event) ([]byte, error) {
	return json.Marshal(event)
}
