---
title: Automate policies and bindings with Go
order: 9
product: wyrwood
relationships:
  references:
    - operator-interface
    - agent-controller-protocol
---

In this tutorial, we build a small Go program that connects to a Wyrwood
controller using `github.com/wyrd-company/wyrwood/operator`, reads its grant,
puts a policy, binds a container, and checks binding readiness. We also validate
a published agent-controller protocol exchange against the published JSON
Schemas.

## Prerequisites

We need:

- Go 1.27 or later
- A running Wyrwood controller reachable over SSH with an approved agent named
  `sample-host` (see [Getting started](getting-started.md))
- Access to the controller web interface to approve the operator key we create

## Step 1: Register and approve an operator key

First, we create a saved operator login on the machine that will run our
program. Replace `<controller-host>` with your controller's SSH hostname.

```bash
wyrwood operator login ssh://<controller-host>:2222 --label tutorial-app
```

Expected output:

```text
Operator key: SHA256:<operator-key-fingerprint>
Controller host key: SHA256:<controller-host-key>
Status: pending
Approve this key on the Operator keys screen of the controller web interface,
and set its grant.
```

Now we open **Operator keys** in the controller web interface, confirm the
fingerprint matches, select `sample-host` under **Agents**, enter `tutorial-kv`
under **Policies**, select **Read**, **Bind**, and **Policy write**, and click
**Approve key**. For how grants bound a key's reach, see
[Integration architecture and wire model](integration-model.md).

We verify the approved grant from the command line:

```bash
wyrwood operator whoami
```

Expected output:

```text
Label:    tutorial-app
Key:      SHA256:<operator-key-fingerprint>
Agents:   sample-host
Policies: tutorial-kv
Actions:  read, bind, policy-write
```

## Step 2: Create a Go module and call the operator package

Now we create a fresh Go module and add the Wyrwood `operator` package:

```bash
mkdir wyrwood-tutorial && cd wyrwood-tutorial
go mod init example.test/wyrwood-tutorial
go get github.com/wyrd-company/wyrwood/operator@latest
```

Next, we write `main.go` to load our saved login profile, put a policy, bind a
container named `app` on `sample-host`, and print its readiness:

```go
package main

import (
	"context"
	"fmt"
	"log"
	"time"

	"github.com/wyrd-company/wyrwood/operator"
)

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	profilePath, err := operator.DefaultProfilePath()
	if err != nil {
		log.Fatal(err)
	}
	profile, err := operator.LoadProfile(profilePath)
	if err != nil {
		log.Fatal(err)
	}
	client, err := profile.Dial(ctx)
	if err != nil {
		log.Fatal(err)
	}
	defer client.Close()

	identity, err := client.Whoami(ctx)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("connected as %s (%s)\n", identity.Label, identity.Fingerprint)

	saved, err := client.PutPolicy(ctx, operator.PolicyPut{
		Name: "tutorial-kv",
		HCL:  `path "kv/data/teams/teal/*" { capabilities = ["read"] }`,
	})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("policy %s revision %d\n", saved.Name, saved.Revision)

	group := uint32(1000)
	bound, err := client.Bind(ctx, operator.BindRequest{
		Agent:    "sample-host",
		Key:      operator.Key{Kind: operator.KeyName, Value: "app"},
		Policies: []string{"tutorial-kv"},
		Settings: operator.Settings{AccessGroup: &group},
	})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("binding %s readiness=%s\n", bound.ID, bound.Status.Readiness)
}
```

Now we run the program:

```bash
go run .
```

Expected output:

```text
connected as tutorial-app (SHA256:<operator-key-fingerprint>)
policy tutorial-kv revision 1
binding b-<id> readiness=waiting
```

Re-running `go run .` produces the same policy revision and binding identifier
because `PutPolicy` and `Bind` are safe to repeat with identical inputs.

## Step 3: Validate a protocol exchange against the published schemas

Programs that inspect or generate agent-controller messages validate against the
published JSON Schemas rather than hand-coding field rules. We download the
published copies:

- [agent-controller-message.schema.json](schemas/agent-controller-message.schema.json)
- [policy.schema.json](schemas/policy.schema.json) (imported by the message
  schema for SSH identity fields)
- Sample `hello` message:
  [agent-controller-hello.json](examples/agent-controller-hello.json)
- Sample `policy-set` message:
  [agent-controller-policy-set.json](examples/agent-controller-policy-set.json)

With both schema files registered by `$id`, we validate both sample messages in
a few lines of Go using `github.com/santhosh-tekuri/jsonschema/v6`:

```go
compiler := jsonschema.NewCompiler()
compiler.AssertFormat()
schemaFiles := []string{
	"policy.schema.json",
	"agent-controller-message.schema.json",
}
for _, file := range schemaFiles {
	raw, _ := os.ReadFile(file)
	var meta map[string]any
	_ = json.Unmarshal(raw, &meta)
	doc, _ := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	_ = compiler.AddResource(meta["$id"].(string), doc)
}
const msgSchemaID = "https://wyrd.foo/wyrwood/schemas/agent-controller-message.json"
schema, _ := compiler.Compile(msgSchemaID)
samples := []string{
	"agent-controller-hello.json",
	"agent-controller-policy-set.json",
}
for _, sample := range samples {
	data, _ := os.ReadFile(sample)
	val, _ := jsonschema.UnmarshalJSON(bytes.NewReader(data))
	if err := schema.Validate(val); err != nil {
		log.Fatalf("%s invalid: %v", sample, err)
	}
	fmt.Printf("%s valid\n", sample)
}
```

Expected output:

```text
agent-controller-hello.json valid
agent-controller-policy-set.json valid
```

## What we built and where to go next

We registered a scoped operator key, automated policy creation and container
binding from Go, and validated a sample agent-controller exchange against the
published JSON Schemas.

Next steps:

- Follow [Integrate scripts and programs](developer-guides.md) for atomic
  binding updates (`ChangeBinding`), SSH agent key selection, and CLI scripting.
- Read [Go operator package reference](operator-go-reference.md) for every
  exported type, sentinel error, and method.
- Read [Agent-controller protocol reference](agent-controller-protocol-reference.md)
  and [Operational events reference](operational-events-reference.md) for wire
  and audit schemas.
