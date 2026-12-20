// ---
// relationships:
//   validates: controller
// ---

package controller

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	gossh "golang.org/x/crypto/ssh"

	"github.com/wyrd-company/wyrwood/internal/protocol"
)

func TestSSHControllerAcceptsCurve25519WithPinnedEd25519HostKey(t *testing.T) {
	harness := startHarness(t)
	const name = "example-agent"
	key := harness.approveAgent(t, name)

	const timeout = 5 * time.Second
	conn, err := net.DialTimeout("tcp", harness.address, timeout)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		t.Fatal(err)
	}
	transport, channels, requests, err := gossh.NewClientConn(conn, harness.address, &gossh.ClientConfig{
		Config: gossh.Config{
			KeyExchanges:   []string{gossh.KeyExchangeCurve25519},
			RekeyThreshold: 1024,
		},
		User:              name,
		Auth:              []gossh.AuthMethod{gossh.PublicKeys(key)},
		HostKeyAlgorithms: []string{gossh.KeyAlgoED25519},
		HostKeyCallback:   gossh.FixedHostKey(harness.hostKey),
	})
	if err != nil {
		t.Fatal(err)
	}
	client := gossh.NewClient(transport, channels, requests)
	defer client.Close()

	// Cross the rekey threshold before opening the agent subsystem on the same connection.
	if _, _, err := client.SendRequest("test-rekey", true, make([]byte, 4096)); err != nil {
		t.Fatal(err)
	}
	session, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if err := session.RequestSubsystem(protocol.SubsystemName); err != nil {
		t.Fatal(err)
	}
}

func TestSSHDependencyUpgradePreservesSessionBoundaries(t *testing.T) {
	harness := startHarness(t)
	key := newAgentKey(t)
	if _, err := harness.dial("example-agent", key); err == nil {
		t.Fatal("unapproved key authenticated")
	}
	if err := harness.controller.DecideAgent(context.Background(), gossh.FingerprintSHA256(key.PublicKey()), true, "operator"); err != nil {
		t.Fatal(err)
	}
	connection, err := harness.dial("example-agent", key)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.client.Close()

	for _, request := range []string{"shell", "exec", "unknown-subsystem"} {
		t.Run(request, func(t *testing.T) {
			session, err := connection.client.NewSession()
			if err != nil {
				t.Fatal(err)
			}
			defer session.Close()
			if request == "unknown-subsystem" {
				if err := session.RequestSubsystem("unsupported"); err == nil {
					t.Fatal("unsupported subsystem accepted")
				}
				return
			}
			if request == "shell" {
				err = session.Shell()
			} else {
				err = session.Start("true")
			}
			if err != nil {
				t.Fatal(err)
			}
			var exit *gossh.ExitError
			if err := session.Wait(); !errors.As(err, &exit) || exit.ExitStatus() != 1 {
				t.Fatalf("session result = %v; want exit status 1", err)
			}
		})
	}
	forwarded, err := connection.client.Dial("tcp", "127.0.0.1:1")
	if err == nil {
		_ = forwarded.Close()
		t.Fatal("port forwarding accepted")
	}
	var channelError *gossh.OpenChannelError
	if !errors.As(err, &channelError) || channelError.Reason != gossh.UnknownChannelType {
		t.Fatalf("forwarding error = %v; want unsupported channel type", err)
	}
}
