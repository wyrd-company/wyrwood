// ---
// relationships:
//   verifies: operator-protocol
// ---

package controller

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"
	gossh "golang.org/x/crypto/ssh"

	"github.com/wyrd-company/wyrwood/internal/protocol"
	"github.com/wyrd-company/wyrwood/internal/schematest"
	"github.com/wyrd-company/wyrwood/operator"
)

// exchange is one request line and the line that answered it.
type exchange struct{ request, response string }

// recorder is an SSH server between the operator package and the controller. It
// opens the controller's operator subsystem with the client's own key, passes
// each line on as it is, and keeps the lines, so that a test reads what crossed
// the wire.
type recorder struct {
	mu        sync.Mutex
	exchanges []exchange
}

func (record *recorder) taken() []exchange {
	record.mu.Lock()
	defer record.mu.Unlock()
	return slices.Clone(record.exchanges)
}

// recordedOperator returns a client of the harness's controller whose lines
// record keeps. key is an approved operator key.
func (harness *harness) recordedOperator(t *testing.T, key gossh.Signer, record *recorder) *operator.Client {
	t.Helper()
	hostKey := newAgentKey(t)
	configuration := &gossh.ServerConfig{PublicKeyCallback: func(gossh.ConnMetadata, gossh.PublicKey) (*gossh.Permissions, error) { return nil, nil }}
	configuration.AddHostKey(hostKey)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	served := make(chan error, 1)
	go func() { served <- harness.relay(listener, configuration, key, record) }()
	client, err := operator.Dial(context.Background(), operator.Config{
		URL: "ssh://" + listener.Addr().String(), Signer: key, HostKey: gossh.FingerprintSHA256(hostKey.PublicKey()), Label: "sample-key",
	})
	_ = listener.Close()
	if err != nil {
		t.Fatalf("Dial() through the recorder = %v", err)
	}
	t.Cleanup(func() {
		_ = client.Close()
		if err := <-served; err != nil {
			t.Errorf("recorder: %v", err)
		}
	})
	return client
}

// relay serves one connection until the client closes it.
func (harness *harness) relay(listener net.Listener, configuration *gossh.ServerConfig, key gossh.Signer, record *recorder) error {
	accepted, err := listener.Accept()
	if err != nil {
		return err
	}
	defer accepted.Close()
	_, channels, requests, err := gossh.NewServerConn(accepted, configuration)
	if err != nil {
		return err
	}
	go gossh.DiscardRequests(requests)
	channel, channelRequests, err := (<-channels).Accept()
	if err != nil {
		return err
	}
	subsystem := <-channelRequests
	var wanted struct{ Name string }
	if err := gossh.Unmarshal(subsystem.Payload, &wanted); err != nil {
		return err
	}
	upstream, err := gossh.Dial("tcp", harness.address, &gossh.ClientConfig{
		User: operator.User("sample-key"), Auth: []gossh.AuthMethod{gossh.PublicKeys(key)}, HostKeyCallback: gossh.FixedHostKey(harness.hostKey), Timeout: 5 * time.Second,
	})
	if err != nil {
		return err
	}
	defer upstream.Close()
	session, err := upstream.NewSession()
	if err != nil {
		return err
	}
	stdin, _ := session.StdinPipe()
	stdout, _ := session.StdoutPipe()
	if err := session.RequestSubsystem(wanted.Name); err != nil {
		return err
	}
	if err := subsystem.Reply(true, nil); err != nil {
		return err
	}
	go gossh.DiscardRequests(channelRequests)
	fromClient, fromController := bufio.NewReader(channel), bufio.NewReader(stdout)
	for {
		request, err := fromClient.ReadString('\n')
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if _, err := io.WriteString(stdin, request); err != nil {
			return err
		}
		response, err := fromController.ReadString('\n')
		if err != nil {
			return err
		}
		record.mu.Lock()
		record.exchanges = append(record.exchanges, exchange{strings.TrimSuffix(request, "\n"), strings.TrimSuffix(response, "\n")})
		record.mu.Unlock()
		if _, err := io.WriteString(channel, response); err != nil {
			return err
		}
	}
}

// Every line that the operator package and the controller exchange is valid
// against the published schema. The exchanges cover each operation's success
// and each error code.
func TestOperatorExchangesMatchTheSchema(t *testing.T) {
	ctx := context.Background()
	failing := false
	harness := startHarnessWith(t, func(inner OpenBao) OpenBao { return failingRoleOpenBao{inner, &failing} })
	agent := harness.connectAgent(t, "sample-host")
	if err := harness.controller.openbao.CreateTransitKey(ctx, "sample-key", "ed25519"); err != nil {
		t.Fatal(err)
	}
	_, key := harness.approvedOperator(t, "sample-operator", fullGrant)
	record := &recorder{}
	client := harness.recordedOperator(t, key, record)

	must := func(what string, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s = %v", what, err)
		}
	}
	refused := func(what string, err, want error) {
		t.Helper()
		if !errors.Is(err, want) {
			t.Fatalf("%s = %v, want %v", what, err, want)
		}
	}

	_, err := client.Whoami(ctx)
	must("Whoami()", err)
	put := operator.PolicyPut{Name: "sample", HCL: samplePolicyHCL, SSH: &operator.PolicySSH{TransitKeys: []string{"sample-key"}}}
	_, err = client.PutPolicy(ctx, put)
	must("PutPolicy()", err)
	_, err = client.PutPolicy(ctx, operator.PolicyPut{Name: "with-value", HCL: `path "kv/data/{{binding.app}}" { capabilities = ["read"] }`})
	must("PutPolicy() with a binding value", err)
	_, err = client.ListPolicies(ctx)
	must("ListPolicies()", err)
	_, err = client.GetPolicy(ctx, "sample")
	must("GetPolicy()", err)

	app := operator.Key{Kind: operator.KeyName, Value: "app"}
	group := uint32(1000)
	bind := operator.BindRequest{Agent: "sample-host", Key: app, Policies: []string{"sample", "with-value"}, Settings: operator.Settings{
		TokenTTL: "30m", TokenMaxTTL: "2h", AccessGroup: &group, Enforcement: "report", Values: map[string]string{"app": "sample-app"}}}
	bound, err := client.Bind(ctx, bind)
	must("Bind()", err)

	// The agent reports a container that does not conform, so that the binding's
	// status carries every field that a report can fill.
	containerID := strings.Repeat("ab", 32)
	stored, err := harness.controller.Store().Binding(ctx, bound.ID)
	must("Binding()", err)
	for _, message := range []protocol.Message{
		protocol.Inventory{Containers: []protocol.Container{{ID: containerID, Name: "app", State: protocol.StateRunning, Keys: []protocol.Key{{Kind: protocol.KeyName, Value: "app"}}}}},
		protocol.BindingStatus{Binding: bound.ID, Assignment: stored.Assignment(), Token: protocol.TokenNone, LastError: "openbao-denied",
			Outcome: protocol.OutcomeNonConforming, FailedItems: []protocol.FailedItem{protocol.FailedMount},
			Consumers: []protocol.ConsumerStatus{{Directory: "/run/wyrwood/containers/app", ContainerID: containerID, AccessGroup: &group,
				Sockets: protocol.Sockets, Failed: protocol.FailedAccessGroup}}},
	} {
		must("Send()", agent.conn.Send(message))
	}
	within(t, "the reported status", func() bool {
		read, err := client.GetBinding(ctx, bound.ID)
		return err == nil && read.Status.Outcome != "" && len(read.Status.Containers) == 1
	})
	_, err = client.Bind(ctx, operator.BindRequest{Agent: "sample-host", Key: operator.Key{Kind: operator.KeyCompose, Value: "shop/web"}, Policies: []string{"sample"}, Directory: "shop-web"})
	must("Bind() with a directory name", err)
	_, err = client.ListBindings(ctx, operator.BindingList{Agent: "sample-host"})
	must("ListBindings()", err)
	_, err = client.ListBindings(ctx, operator.BindingList{})
	must("ListBindings() of every agent", err)

	change := operator.BindingChange{ID: bound.ID, Revision: bound.Revision, Policies: []string{"sample"}}
	changed, err := client.ChangeBinding(ctx, change)
	must("ChangeBinding()", err)

	_, err = client.ChangeBinding(ctx, change)
	refused("ChangeBinding() at a stale revision", err, operator.ErrRevisionDiffers)
	_, err = client.Bind(ctx, bind)
	refused("Bind() with another selection", err, operator.ErrBindingDiffers)
	_, err = client.GetPolicy(ctx, "absent")
	refused("GetPolicy() of an absent policy", err, operator.ErrNotFound)
	_, err = client.Bind(ctx, operator.BindRequest{Agent: "sample-host", Key: operator.Key{Kind: operator.KeyName, Value: "other"}, Policies: []string{"absent"}})
	refused("Bind() with an absent policy", err, operator.ErrInvalid)
	_, err = client.PutPolicy(ctx, operator.PolicyPut{Name: "sample", HCL: samplePolicyHCL, SSH: &operator.PolicySSH{TransitKeys: []string{"absent-key"}}})
	refused("PutPolicy() with an absent Transit key", err, operator.ErrInvalid)

	failing = true
	pending := operator.BindingChange{ID: bound.ID, Revision: changed.Revision, Policies: []string{"sample"}, Settings: operator.Settings{TokenTTL: "10m"}}
	_, err = client.ChangeBinding(ctx, pending)
	refused("ChangeBinding() while OpenBao fails", err, operator.ErrPending)
	failing = false

	database, err := sql.Open("sqlite", "file:"+filepath.Join(harness.state, "controller.db")+"?_pragma=busy_timeout(5000)")
	must("Open()", err)
	defer database.Close()
	_, err = database.Exec(`CREATE TRIGGER injected_fault BEFORE DELETE ON bindings BEGIN SELECT RAISE(ABORT, 'injected fault'); END`)
	must("Exec()", err)
	_, err = client.Unbind(ctx, operator.UnbindRequest{ID: bound.ID})
	refused("Unbind() under a store fault", err, operator.ErrFailed)
	_, err = database.Exec(`DROP TRIGGER injected_fault`)
	must("Exec()", err)
	_, err = client.Unbind(ctx, operator.UnbindRequest{Agent: "sample-host", Key: &app})
	must("Unbind() by key", err)
	_, err = client.Unbind(ctx, operator.UnbindRequest{ID: bound.ID})
	must("Unbind() of an absent binding", err)

	fingerprint := gossh.FingerprintSHA256(key.PublicKey())
	narrow := operator.Grant{Agents: []string{"sample-host"}, Policies: []string{}, Actions: []operator.Action{operator.ActionRead}}
	must("ChangeOperatorKeyGrant()", harness.controller.ChangeOperatorKeyGrant(ctx, fingerprint, fullGrant, narrow, "sample-approver"))
	_, err = client.Whoami(ctx)
	must("Whoami() with a grant that holds names", err)
	_, err = client.GetPolicy(ctx, "sample")
	refused("GetPolicy() outside the grant", err, operator.ErrOutsideGrant)
	must("RevokeOperatorKey()", harness.controller.RevokeOperatorKey(ctx, fingerprint, "sample-approver"))
	_, err = client.Whoami(ctx)
	refused("Whoami() after revocation", err, operator.ErrNotApproved)

	schema := messageSchema(t)
	succeeded, codes := map[string]bool{}, map[string]bool{}
	for _, crossed := range record.taken() {
		var request operator.Request
		var response operator.Response
		must("request line", json.Unmarshal([]byte(crossed.request), &request))
		must("response line", json.Unmarshal([]byte(crossed.response), &response))
		answer := string(request.Operation) + "-response"
		if response.Error != nil {
			answer = "error-response"
			codes[string(response.Error.Code)] = true
		} else {
			succeeded[string(request.Operation)] = true
		}
		for _, check := range []struct{ line, definition string }{
			{crossed.request, string(request.Operation) + "-request"}, {crossed.request, ""}, {crossed.response, answer}, {crossed.response, ""},
		} {
			if err := schematest.Validate(schema(check.definition), []byte(check.line)); err != nil {
				t.Errorf("%s: %s\n%v", request.Operation, check.line, err)
			}
		}
	}
	definitions := schematest.Load(t, schematest.OperatorMessage)["$defs"].(map[string]any)
	for name := range definitions {
		if operation, ok := strings.CutSuffix(name, "-request"); ok && !succeeded[operation] {
			t.Errorf("no %s request succeeded, so its response was not checked", operation)
		}
	}
	for _, code := range definitions["error"].(map[string]any)["properties"].(map[string]any)["code"].(map[string]any)["enum"].([]any) {
		if !codes[code.(string)] {
			t.Errorf("no response carried the code %s; the exchanges carried %v", code, slices.Sorted(maps.Keys(codes)))
		}
	}
}

// messageSchema returns the compiled schema of one definition, or of a whole
// line when the name is empty.
func messageSchema(t *testing.T) func(definition string) *jsonschema.Schema {
	compiled := map[string]*jsonschema.Schema{}
	return func(definition string) *jsonschema.Schema {
		t.Helper()
		if compiled[definition] == nil {
			compiled[definition] = schematest.CompileDefinition(t, schematest.OperatorMessage, definition)
		}
		return compiled[definition]
	}
}

// A program that does not use the operator package writes its own lines. The
// schema and the controller agree on which of them are requests.
func TestTheSchemaAndTheControllerRefuseTheSameRequests(t *testing.T) {
	ctx := context.Background()
	harness := startHarness(t)
	harness.approveAgent(t, "sample-host")
	harness.savePolicy(t, "sample")
	_, key := harness.approvedOperator(t, "sample-operator", fullGrant)
	fingerprint := gossh.FingerprintSHA256(key.PublicKey())
	schema := messageSchema(t)("request")
	request := func(operation, body string) string {
		return `{"version":1,"operation":"` + operation + `","body":` + body + `}`
	}
	const target = `"agent":"sample-host","key":{"kind":"name","value":"app"}`
	for _, attempt := range []struct {
		name, line string
		refused    bool
	}{
		{"no body where none is needed", `{"version":1,"operation":"policy-list"}`, false},
		{"bind without settings", request("bind", `{`+target+`,"policies":["sample"]}`), false},
		{"bind with empty settings", request("bind", `{`+target+`,"policies":["sample"],"settings":{"token-ttl":"","token-max-ttl":"","enforcement":""}}`), false},
		{"bind with a directory name", request("bind", `{"agent":"sample-host","key":{"kind":"compose","value":"shop/web"},"policies":["sample"],"directory":"shop-web"}`), false},
		{"list of every agent", request("binding-list", `{}`), false},
		{"unbind by key", request("unbind", `{`+target+`}`), false},

		{"another version", `{"version":2,"operation":"whoami"}`, true},
		{"no version", `{"operation":"whoami"}`, true},
		{"unknown operation", `{"version":1,"operation":"delete-everything"}`, true},
		{"unknown field", `{"version":1,"operation":"whoami","extra":true}`, true},
		{"unknown body field", request("policy-get", `{"name":"sample","extra":true}`), true},
		{"unknown settings field", request("bind", `{`+target+`,"policies":["sample"],"settings":{"extra":true}}`), true},
		{"missing body", `{"version":1,"operation":"binding-list"}`, true},
		{"invalid policy name", request("policy-put", `{"name":"Not_A_Slug","hcl":""}`), true},
		{"repeated Transit key", request("policy-put", `{"name":"sample","hcl":"","ssh":{"transit-keys":["a","a"]}}`), true},
		{"unknown key kind", request("bind", `{"agent":"sample-host","key":{"kind":"other","value":"app"},"policies":["sample"]}`), true},
		{"empty key value", request("bind", `{"agent":"sample-host","key":{"kind":"name","value":""},"policies":["sample"]}`), true},
		{"bind without policies", request("bind", `{`+target+`,"policies":[]}`), true},
		{"repeated policy", request("bind", `{`+target+`,"policies":["sample","sample"]}`), true},
		{"invalid lifetime", request("bind", `{`+target+`,"policies":["sample"],"settings":{"token-ttl":"30s"}}`), true},
		{"invalid enforcement", request("bind", `{`+target+`,"policies":["sample"],"settings":{"enforcement":"never"}}`), true},
		{"directory name for a name key", request("bind", `{`+target+`,"policies":["sample"],"directory":"app"}`), true},
		{"invalid directory name", request("bind", `{"agent":"sample-host","key":{"kind":"compose","value":"shop/api"},"policies":["sample"],"directory":"shop/api"}`), true},
		{"directory name on a change", request("binding-change", `{"id":"b-1","revision":1,"policies":["sample"],"directory":"shop-web"}`), true},
		{"change without a revision", request("binding-change", `{"id":"b-1","policies":["sample"]}`), true},
		{"unbind that selects nothing", request("unbind", `{}`), true},
		{"unbind by ID and by key", request("unbind", `{"id":"b-1",`+target+`}`), true},
		{"unbind by agent alone", request("unbind", `{"agent":"sample-host"}`), true},
	} {
		t.Run(attempt.name, func(t *testing.T) {
			if err := schematest.Validate(schema, []byte(attempt.line)); (err != nil) != attempt.refused {
				t.Errorf("the schema says %v", err)
			}
			response := harness.controller.answerOperator(ctx, fingerprint, []byte(attempt.line))
			if attempt.refused && (response.Error == nil || response.Error.Code != operator.CodeInvalid) || !attempt.refused && response.Error != nil {
				t.Errorf("the controller answers %+v", response.Error)
			}
		})
	}
}

// lineStream is a session whose client sent input and closed its side.
type lineStream struct {
	io.Reader
	bytes.Buffer
}

func (stream *lineStream) Read(data []byte) (int, error) { return stream.Reader.Read(data) }

// The longest request line is answered. One byte more ends the session with no
// answer, and nothing after it is read.
func TestARequestLineIsLessThanItsLimit(t *testing.T) {
	harness := startHarness(t)
	_, key := harness.approvedOperator(t, "sample-operator", fullGrant)
	fingerprint := gossh.FingerprintSHA256(key.PublicKey())
	const whoami = `{"version":1,"operation":"whoami"}`
	for name, attempt := range map[string]struct{ bytes, answers int }{
		"the longest line": {operator.MaximumLineBytes - 1, 2},
		"one byte more":    {operator.MaximumLineBytes, 0},
	} {
		line := whoami + strings.Repeat(" ", attempt.bytes-len(whoami)-1) + "\n"
		stream := &lineStream{Reader: strings.NewReader(line + whoami + "\n")}
		harness.controller.serveOperatorRequests(context.Background(), fingerprint, stream)
		if answers := strings.Count(stream.String(), "\n"); answers != attempt.answers {
			t.Errorf("%s: %d answers, want %d", name, answers, attempt.answers)
		}
	}
}
