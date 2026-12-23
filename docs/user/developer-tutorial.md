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
- The `wyrwood` CLI installed on the machine where we create the saved operator
  login (see [Install and upgrade Wyrwood](install.md#agent))
- A running Wyrwood controller reachable over SSH with an approved, connected
  agent (see [Getting started](getting-started.md)). Note the agent's hostname
  shown on the **Agents** screen of the controller web interface; we use it as
  `<agent-name>` below.
- Access to the controller web interface to approve the operator key we create

## Step 1: Register and approve an operator key

First, we create a saved operator login on the machine that will run our
program. Replace `<controller-host>` with your controller's SSH hostname. On
the first login, the CLI displays the controller's SSH host-key fingerprint and
asks us to confirm it before saving the profile; compare the fingerprint with
the controller web interface or `wyrwood controller host-key`, then answer `y`
if it matches:

```bash
wyrwood operator login ssh://<controller-host>:2222 --label tutorial-app
```

Expected output:

```text
Operator key: SHA256:<operator-key-fingerprint>
Controller host key: SHA256:<controller-host-key>
Compare it with the web interface or 'wyrwood controller host-key'.
Accept this controller? [y/N] y
Controller host key: SHA256:<controller-host-key>
Status: pending
Approve this key on the Operator keys screen of the controller web interface,
and set its grant.
```

Now we open **Operator keys** in the controller web interface, confirm the
fingerprint matches, select `<agent-name>` (the connected agent's hostname
shown on **Agents**) under **Agents**, enter `tutorial-kv` in **Other policy
names** under **Policies**, leave **Read policies and bindings** checked and
also check **Create, change, and remove bindings** and **Create and change
policies** under **Actions**, and click **Approve key**. For how grants bound a
key's reach, see
[Integration architecture and wire model](integration-model.md).

We verify the approved grant from the command line:

```bash
wyrwood operator whoami
```

Expected output:

```text
Label:    tutorial-app
Key:      SHA256:<operator-key-fingerprint>
Agents:   <agent-name>
Policies: tutorial-kv
Actions:  read, bind, policy-write
```

## Step 2: Create a Go module and call the operator package

Now we create a fresh Go module and add the Wyrwood `operator` package:

```bash
mkdir -p wyrwood-go-tutorial && cd wyrwood-go-tutorial
go mod init example.test/wyrwood-go-tutorial
go get github.com/wyrd-company/wyrwood/operator@latest
```

Next, we write `main.go` to load our saved login profile, put a policy, bind a
fresh container name `tutorial-app` on `<agent-name>` (distinct from the `app`
container used in [Getting started](getting-started.md)), and print its
readiness. Replace `<agent-name>` with the connected agent hostname selected in
Step 1. We omit `AccessGroup` so the binding uses owner-only access on any
approved agent; for non-root containers that need a reported host GID, see
[Access group](policies-and-contracts.md#access-group). Leaving `tutorial-app`
absent on `<agent-name>` produces the `waiting` readiness state below while the
agent prepares its consumer directory:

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

	bound, err := client.Bind(ctx, operator.BindRequest{
		Agent:    "<agent-name>",
		Key:      operator.Key{Kind: operator.KeyName, Value: "tutorial-app"},
		Policies: []string{"tutorial-kv"},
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
published JSON Schemas rather than hand-coding field rules.

First, we create and enter a fresh sibling directory outside
`wyrwood-go-tutorial/` so this validator has its own Go module:

```bash
mkdir -p ../wyrwood-schema-check && cd ../wyrwood-schema-check
```

Now we download these four files and save them directly in
`wyrwood-schema-check/`:

- [policy.schema.json](schemas/policy.schema.json) (imported by the message
  schema for SSH identity fields)
- [agent-controller-message.schema.json](schemas/agent-controller-message.schema.json)
- [agent-controller-hello.json](examples/agent-controller-hello.json)
- [agent-controller-policy-set.json](examples/agent-controller-policy-set.json)

Next, inside `wyrwood-schema-check/`, we initialize the module and add
`github.com/santhosh-tekuri/jsonschema/v6`:

```bash
go mod init example.test/wyrwood-schema-check
go get github.com/santhosh-tekuri/jsonschema/v6@v6.0.3
```

Next, we save this complete program as `main.go` in `wyrwood-schema-check/`:

```go
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"os"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

func main() {
	compiler := jsonschema.NewCompiler()
	compiler.AssertFormat()
	schemaFiles := []string{
		"policy.schema.json",
		"agent-controller-message.schema.json",
	}
	for _, file := range schemaFiles {
		raw, err := os.ReadFile(file)
		if err != nil {
			log.Fatal(err)
		}
		var meta map[string]any
		if err := json.Unmarshal(raw, &meta); err != nil {
			log.Fatal(err)
		}
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
		if err != nil {
			log.Fatal(err)
		}
		if err := compiler.AddResource(meta["$id"].(string), doc); err != nil {
			log.Fatal(err)
		}
	}
	const schemaID = "https://wyrd.foo/wyrwood/schemas/agent-controller-message.json"
	schema, err := compiler.Compile(schemaID)
	if err != nil {
		log.Fatal(err)
	}
	samples := []string{
		"agent-controller-hello.json",
		"agent-controller-policy-set.json",
	}
	for _, sample := range samples {
		data, err := os.ReadFile(sample)
		if err != nil {
			log.Fatal(err)
		}
		val, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
		if err != nil {
			log.Fatal(err)
		}
		if err := schema.Validate(val); err != nil {
			log.Fatalf("%s invalid: %v", sample, err)
		}
		fmt.Printf("%s valid\n", sample)
	}
}
```

Now we run the validator:

```bash
go run .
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
