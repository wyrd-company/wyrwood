// ---
// relationships:
//   verifies:
//     - agent
//     - agent-controller-protocol
// ---

package agent

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wyrd-company/wyrwood/internal/consumer"
	"github.com/wyrd-company/wyrwood/internal/engine"
	"github.com/wyrd-company/wyrwood/internal/engine/enginetest"
	"github.com/wyrd-company/wyrwood/internal/events"
	"github.com/wyrd-company/wyrwood/internal/policy"
	"github.com/wyrd-company/wyrwood/internal/protocol"
)

func shopKey() protocol.Key { return protocol.Key{Kind: protocol.KeyCompose, Value: "shop/web"} }

func directoryBinding(directory string) protocol.Binding {
	bound := preparedBinding(shopKey(), policy.DefaultSettings())
	bound.Directory = directory
	return bound
}

// shopContainer is a Compose service container that carries shopKey, mounts
// source at the contract's target, and sets the contract's environment.
func shopContainer(bound protocol.Binding, name, source string) engine.Container {
	container := engine.Container{Name: "/" + name}
	container.State.Status = "running"
	container.Config.Labels = map[string]string{"com.docker.compose.project": "shop", "com.docker.compose.service": "web"}
	for _, entry := range bound.Policy.Contract.ExpandedEnv() {
		container.Config.Env = append(container.Config.Env, entry.Name+"="+entry.Value)
	}
	container.Mounts = []engine.Mount{{Type: "bind", Source: source, Destination: bound.Policy.Contract.MountTarget}}
	return container
}

// A binding whose key is not name, with a directory, prepares that directory
// and its sockets before any container exists, and asks for no token.
func TestDirectoryBindingPrepares(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	instance := newRecreateAgent(t, enginetest.New())
	var requests atomic.Int32
	instance.creds.request = func(string) { requests.Add(1) }
	instance.creds.retryDelay = time.Millisecond
	bound := directoryBinding("shop-web")
	instance.applyPolicySet(ctx, preparedSet("http://127.0.0.1:1", bound))

	path := instance.root.DirectoryPath("shop-web")
	for _, name := range []string{consumer.VaultSocket, consumer.SSHAgentSocket} {
		if got := probe(t, filepath.Join(path, name)); !strings.HasPrefix(got, "example false") {
			t.Fatalf("socket %s = %q", name, got)
		}
	}
	status := onlyStatus(t, instance)
	if status.Token != protocol.TokenNone || len(status.Consumers) != 1 || status.Consumers[0].Directory != path ||
		status.Consumers[0].ContainerID != "" || status.Consumers[0].Failed != "" || !slices.Equal(status.Consumers[0].Sockets, protocol.Sockets) {
		t.Fatalf("status = %#v", status)
	}
	time.Sleep(50 * time.Millisecond)
	if got := requests.Load(); got != 0 {
		t.Fatalf("credential requests with no container = %d", got)
	}
}

// Every container the binding governs uses the stored directory, not one named
// after the container. A removal revokes the token and keeps the directory.
func TestDirectoryBindingServesItsContainer(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	openBao := newFakeOpenBao(t)
	engineFake := enginetest.New()
	instance := newRecreateAgent(t, engineFake)
	var requests atomic.Int32
	instance.creds.request = func(string) { requests.Add(1) }
	instance.creds.retryDelay = 5 * time.Millisecond
	bound := directoryBinding("shop-web")
	instance.applyPolicySet(ctx, preparedSet(openBao.server.URL, bound))
	path := instance.root.DirectoryPath("shop-web")
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}

	engineFake.Add(shopContainer(bound, "shop-web-1", path))
	added, _ := engineFake.ByName("shop-web-1")
	instance.reconcileContainer(ctx, added.ID)
	eventually(t, "a credential request at first observation", func() bool { return requests.Load() >= 1 })
	deliverToken(ctx, t, instance, bound, "role-a")
	if _, err := os.Stat(instance.root.DirectoryPath("shop-web-1")); !os.IsNotExist(err) {
		t.Fatalf("a directory named after the container: %v", err)
	}
	instance.mu.Lock()
	result := instance.results[bound.Binding]
	instance.mu.Unlock()
	if result.Outcome != protocol.OutcomeConforming {
		t.Fatalf("contract result = %#v", result)
	}
	if inventory := instance.inventory(); len(inventory.Containers) != 1 || inventory.Containers[0].ConsumerDirectory != path {
		t.Fatalf("inventory = %#v", inventory)
	}
	status := onlyStatus(t, instance)
	if status.Token != protocol.TokenValid || len(status.Consumers) != 1 || status.Consumers[0].Directory != path || status.Consumers[0].ContainerID != added.ID {
		t.Fatalf("status = %#v", status)
	}

	engineFake.Destroy(added.ID)
	instance.reconcileContainer(ctx, added.ID)
	if heldValue(instance.creds, bound.Binding) != "" {
		t.Fatal("token held with no container")
	}
	eventually(t, "the revoked token", func() bool {
		openBao.mu.Lock()
		defer openBao.mu.Unlock()
		return slices.Contains(openBao.revoked, "token-role-a")
	})
	after, err := os.Stat(path)
	if err != nil || !os.SameFile(before, after) {
		t.Fatalf("consumer directory changed at removal: %v", err)
	}
	if got := probe(t, filepath.Join(path, consumer.VaultSocket)); !strings.HasPrefix(got, "example false") {
		t.Fatalf("socket after removal = %q", got)
	}
	for _, event := range instance.events.Recent(100) {
		if event.Operation == events.OperationBindingRetired {
			t.Fatal("removing the container retired a binding the controller still holds")
		}
	}
}

// A policy set that moves a reported container to another directory, or back,
// reports the container again, so that the controller's setup examples name the
// directory that exists. A set that moves none reports nothing. An unbind reports
// nothing either: the controller can still hold the binding, and would answer an
// inventory with a set that brings it back, for the agent to enforce as new.
func TestAMovedContainerIsReportedAgain(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	engineFake := enginetest.New()
	instance := newRecreateAgent(t, engineFake)
	bound := directoryBinding("shop-web")
	engineFake.Add(shopContainer(bound, "shop-web-1", instance.root.DirectoryPath("shop-web-1")))
	session := &controllerSession{queue: make(chan protocol.Message, 64)}
	instance.mu.Lock()
	instance.session = session
	instance.mu.Unlock()
	if err := instance.fullReconcile(ctx); err != nil {
		t.Fatal(err)
	}
	reported := func() []string {
		var directories []string
		for {
			select {
			case message := <-session.queue:
				if inventory, ok := message.(protocol.Inventory); ok {
					directories = append(directories, inventory.Containers[0].ConsumerDirectory)
				}
			default:
				return directories
			}
		}
	}
	own := []string{instance.root.DirectoryPath("shop-web-1")}
	if got := reported(); !slices.Equal(got, own) {
		t.Fatalf("reported directories before a binding = %v", got)
	}
	set := preparedSet("http://127.0.0.1:1", bound)
	for _, step := range []struct {
		name  string
		apply func()
		want  []string
	}{
		{"a binding with a directory", func() { instance.applyPolicySet(ctx, set) }, []string{instance.root.DirectoryPath("shop-web")}},
		{"the same set", func() { instance.applyPolicySet(ctx, set) }, nil},
		{"an unbind", func() { instance.unbind(ctx, bound.Binding) }, nil},
		{"a set without the binding", func() { instance.applyPolicySet(ctx, preparedSet("http://127.0.0.1:1")) }, own},
	} {
		step.apply()
		if got := reported(); !slices.Equal(got, step.want) {
			t.Fatalf("%s: reported directories = %v, want %v", step.name, got, step.want)
		}
	}
}

// A binding's directory belongs to it alone. A container whose name is that
// directory, governed by another binding, gets no consumer directory there.
func TestDirectoryBelongsToItsBinding(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	engineFake := enginetest.New()
	instance := newRecreateAgent(t, engineFake)
	owner := directoryBinding("shared")
	other := preparedBinding(protocol.Key{Kind: protocol.KeyDevcontainer, Value: "/src/app"}, policy.DefaultSettings())
	other.Binding = "bnd-2"
	container := engine.Container{Name: "/shared"}
	container.State.Status = "running"
	container.Config.Labels = map[string]string{"devcontainer.local_folder": "/src/app"}
	engineFake.Add(container)
	if err := instance.fullReconcile(ctx); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		instance.applyPolicySet(ctx, preparedSet("http://127.0.0.1:1", owner, other))
		instance.mu.Lock()
		state := instance.consumers["shared"]
		result := instance.results[other.Binding]
		instance.mu.Unlock()
		if state == nil || state.binding != owner.Binding {
			t.Fatalf("consumer shared = %#v", state)
		}
		if result.Outcome != protocol.OutcomeNonConforming || !slices.Contains(result.FailedItems, protocol.FailedConsumerDirectory) {
			t.Fatalf("result of the other binding = %#v", result)
		}
	}
}

// A recreate mounts the binding's directory, not one named after the container.
func TestDirectoryBindingRecreateMountsIt(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	engineFake := enginetest.New()
	instance := newRecreateAgent(t, engineFake)
	bound := directoryBinding("shop-web")
	bound.Policy.Contract.Enforcement = policy.EnforcementRecreate
	bound.Assignment = bound.Policy.Identity()
	unmounted := shopContainer(bound, "shop-web-1", "/elsewhere")
	engineFake.Add(unmounted)
	if err := instance.fullReconcile(ctx); err != nil {
		t.Fatal(err)
	}
	instance.applyPolicySet(ctx, preparedSet("http://127.0.0.1:1", bound))
	instance.engineWorkers.Wait()
	recreated, ok := engineFake.ByName("shop-web-1")
	if !ok || len(recreated.Mounts) != 1 || recreated.Mounts[0].Source != instance.root.DirectoryPath("shop-web") {
		t.Fatalf("recreated container = %#v", recreated)
	}
}

// A container whose start failed on the binding's directory is started once the
// directory and its sockets are ready.
func TestDirectoryBindingStartsAfterAFailedMount(t *testing.T) {
	fake := enginetest.New()
	paths := newPaths(t)
	directory := filepath.Join(paths.Runtime, "containers", "shop-web")
	instance := newRecreateAgentAt(t, socketsAtStart{Fake: fake, t: t, directory: directory}, paths)
	instance.config.AllowRecreate = false
	bound := directoryBinding("shop-web")
	failed := shopContainer(bound, "shop-web-1", directory)
	failed.State.Status = "exited"
	failed.State.Error = bootFailure(directory)
	failed.HostConfig.RestartPolicy.Name = "always"
	fake.Add(failed)
	added, _ := fake.ByName("shop-web-1")
	instance.applyPolicySet(context.Background(), preparedSet("http://127.0.0.1:1", bound))
	if err := instance.fullReconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	instance.engineWorkers.Wait()
	if started, err := fake.Inspect(context.Background(), added.ID); err != nil || started.State.Status != "running" {
		t.Fatalf("container = %q, %v; calls %v", started.State.Status, err, fake.CallLog())
	}
}
