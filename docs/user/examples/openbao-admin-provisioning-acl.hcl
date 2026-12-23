path "sys/mounts" {
  capabilities = ["read"]
}

path "sys/capabilities-self" {
  capabilities = ["update"]
}

path "sys/auth/admin-oidc" {
  capabilities = ["read", "update", "delete", "sudo"]
}

path "sys/auth/admin-oidc/tune" {
  capabilities = ["read", "update", "sudo"]
}

path "auth/admin-oidc/config" {
  capabilities = ["read", "create", "update"]
}

path "auth/admin-oidc/role" {
  capabilities = ["list"]
}

path "auth/admin-oidc/role/admin" {
  capabilities = ["read", "create", "update", "delete"]
}

path "sys/policies/acl/namespace-admin" {
  capabilities = ["read", "create", "update", "delete"]
}
