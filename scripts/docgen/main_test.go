// ---
// relationships:
//   verifies:
//     - configuration
//     - policy
//     - command-line-interface
//     - agent-controller-protocol
//     - operational-events
//     - operator-interface
// ---

package main

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func copyTree(t *testing.T, srcRoot, dstRoot string, relPaths ...string) {
	t.Helper()
	for _, rel := range relPaths {
		src := filepath.Join(srcRoot, filepath.FromSlash(rel))
		info, err := os.Stat(src)
		if err != nil {
			t.Fatalf("stat %s: %v", rel, err)
		}
		if !info.IsDir() {
			data, err := os.ReadFile(src)
			if err != nil {
				t.Fatalf("read %s: %v", rel, err)
			}
			dst := filepath.Join(dstRoot, filepath.FromSlash(rel))
			if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
				t.Fatalf("mkdir %s: %v", dst, err)
			}
			if err := os.WriteFile(dst, data, 0o644); err != nil {
				t.Fatalf("write %s: %v", dst, err)
			}
			continue
		}
		err = filepath.WalkDir(src, func(path string, entry fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			sub, err := filepath.Rel(srcRoot, path)
			if err != nil {
				return err
			}
			dst := filepath.Join(dstRoot, sub)
			if entry.IsDir() {
				return os.MkdirAll(dst, 0o755)
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			return os.WriteFile(dst, data, 0o644)
		})
		if err != nil {
			t.Fatalf("copy %s: %v", rel, err)
		}
	}
}

func repoRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	return filepath.Clean(filepath.Join(wd, "..", ".."))
}

func TestGenerateCheckAndDriftGuards(t *testing.T) {
	src := repoRoot(t)
	tmp := t.TempDir()
	copyTree(t, src, tmp,
		"docs/specifications",
		"docs/user/examples",
		"operator",
		"internal/command",
	)

	// Initial generation + check passes.
	if err := run(tmp, false); err != nil {
		t.Fatalf("generate failed: %v", err)
	}
	if err := run(tmp, true); err != nil {
		t.Fatalf("check after generate failed: %v", err)
	}

	// Drift guard: mutating a canonical schema without regenerating must fail.
	schemaPath := filepath.Join(tmp, "docs/specifications/policy.schema.json")
	origSchema, err := os.ReadFile(schemaPath)
	if err != nil {
		t.Fatalf("read policy schema: %v", err)
	}
	mutated := strings.Replace(string(origSchema), "Wyrwood policy", "Wyrwood mutated policy", 1)
	if err := os.WriteFile(schemaPath, []byte(mutated), 0o644); err != nil {
		t.Fatalf("write mutated schema: %v", err)
	}
	if err := run(tmp, true); err == nil {
		t.Fatal("expected check to fail when canonical schema changed without regeneration")
	}
	if err := os.WriteFile(schemaPath, origSchema, 0o644); err != nil {
		t.Fatalf("restore policy schema: %v", err)
	}

	// Drift guard: mutating an operator Go doc comment without regenerating must fail.
	opPath := filepath.Join(tmp, "operator/errors.go")
	origOp, err := os.ReadFile(opPath)
	if err != nil {
		t.Fatalf("read operator/errors.go: %v", err)
	}
	mutatedOp := strings.Replace(string(origOp), "controller unreachable", "controller temporarily unreachable", 1)
	if err := os.WriteFile(opPath, []byte(mutatedOp), 0o644); err != nil {
		t.Fatalf("write mutated operator/errors.go: %v", err)
	}
	if err := run(tmp, true); err == nil {
		t.Fatal("expected check to fail when operator Go comments changed without regeneration")
	}
	if err := os.WriteFile(opPath, origOp, 0o644); err != nil {
		t.Fatalf("restore operator/errors.go: %v", err)
	}

	// Obsolete schema guard: extra file under docs/user/schemas/ must fail.
	extraSchema := filepath.Join(tmp, "docs/user/schemas/obsolete.schema.json")
	if err := os.WriteFile(extraSchema, []byte("{}\n"), 0o644); err != nil {
		t.Fatalf("write extra schema: %v", err)
	}
	if err := run(tmp, true); err == nil {
		t.Fatal("expected check to fail on obsolete schema file")
	}
	if err := os.Remove(extraSchema); err != nil {
		t.Fatalf("remove extra schema: %v", err)
	}

	// Obsolete generated page guard: extra generated markdown must fail.
	extraPage := filepath.Join(tmp, "docs/user/obsolete-reference.md")
	if err := os.WriteFile(extraPage, []byte(generatedMarker+"\n"), 0o644); err != nil {
		t.Fatalf("write extra generated page: %v", err)
	}
	if err := run(tmp, true); err == nil {
		t.Fatal("expected check to fail on obsolete generated markdown page")
	}
	if err := os.Remove(extraPage); err != nil {
		t.Fatalf("remove extra page: %v", err)
	}

	// Missing generated output guard: removing a generated page must fail.
	policyRef := filepath.Join(tmp, "docs/user/policy-reference.md")
	origRef, err := os.ReadFile(policyRef)
	if err != nil {
		t.Fatalf("read policy-reference.md: %v", err)
	}
	if err := os.Remove(policyRef); err != nil {
		t.Fatalf("remove policy-reference.md: %v", err)
	}
	if err := run(tmp, true); err == nil {
		t.Fatal("expected check to fail when a generated page is missing")
	}
	if err := os.WriteFile(policyRef, origRef, 0o644); err != nil {
		t.Fatalf("restore policy-reference.md: %v", err)
	}

	// Invalid example guard: corrupting an example must fail.
	examplePath := filepath.Join(tmp, "docs/user/examples/agent.yml")
	origExample, err := os.ReadFile(examplePath)
	if err != nil {
		t.Fatalf("read agent.yml: %v", err)
	}
	if err := os.WriteFile(examplePath, []byte("unknown-field: true\n"), 0o644); err != nil {
		t.Fatalf("corrupt agent.yml: %v", err)
	}
	if err := run(tmp, true); err == nil {
		t.Fatal("expected check to fail on invalid example")
	}
	if err := os.WriteFile(examplePath, origExample, 0o644); err != nil {
		t.Fatalf("restore agent.yml: %v", err)
	}

	// Provisioning ACL contract guard: empty file or missing capability must fail.
	aclPath := filepath.Join(tmp, "docs/user/examples/openbao-admin-provisioning-acl.hcl")
	origACL, err := os.ReadFile(aclPath)
	if err != nil {
		t.Fatalf("read provisioning ACL: %v", err)
	}
	for name, bad := range map[string]string{
		"empty":        "# Empty provisioning policy\n",
		"missing sudo": strings.Replace(string(origACL), `"sudo"`, `"read"`, 1),
	} {
		if err := os.WriteFile(aclPath, []byte(bad), 0o644); err != nil {
			t.Fatalf("write bad ACL (%s): %v", name, err)
		}
		if err := run(tmp, true); err == nil {
			t.Fatalf("expected check to fail on invalid provisioning ACL (%s)", name)
		}
	}
	if err := os.WriteFile(aclPath, origACL, 0o644); err != nil {
		t.Fatalf("restore provisioning ACL: %v", err)
	}

	// Pipe escaping and protocol constraint guards.
	protoDoc, err := os.ReadFile(filepath.Join(tmp, "docs/user/agent-controller-protocol-reference.md"))
	if err != nil {
		t.Fatalf("read protocol reference: %v", err)
	}
	protoText := string(protoDoc)
	if strings.Contains(protoText, `\\|`) {
		t.Fatal("generated protocol reference contains double-escaped pipe separator")
	}
	for _, want := range []string{
		"pattern `^[0-9]+(m\\|h)$`",
		"| `bindings[].directory` | `$ref` (`directory-name`) | no | - | forbidden when `key.kind` is `name` |",
		"| `failed-items` | array of `string` | no | - | items: one of `mount`, `env`, `access-group`, `consumer-directory`, `socket-access`, `recreate-not-allowed` |",
		"| `consumers[].sockets` | array of `string` (enum) | no | - | items: one of `vault.sock`, `ssh-agent.sock` |",
		"| `consumers[].failed` | `$ref` (`contract-result/properties/failed-items/items`) | no | - | one of `mount`, `env`, `access-group`, `consumer-directory`, `socket-access`, `recreate-not-allowed` |",
	} {
		if !strings.Contains(protoText, want) {
			t.Fatalf("generated protocol reference missing expected constraint row %q", want)
		}
	}

	// Clean state passes again.
	if err := run(tmp, true); err != nil {
		t.Fatalf("final check failed: %v", err)
	}
}
