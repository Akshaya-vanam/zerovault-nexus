package zerovault.authz

# Mirrors backend/src/policy/rbac.js. Default deny.
default allow := false

role_actions := {
	"admin": {"secret:read", "secret:write", "secret:delete", "lease:revoke", "audit:read"},
	"writer": {"secret:read", "secret:write"},
	"reader": {"secret:read"},
	"auditor": {"audit:read"},
}

namespaced(action) if startswith(action, "secret:")
namespaced("lease:revoke")

allow if {
	role_actions[input.user.role][input.action]
	not namespaced(input.action)
}

allow if {
	role_actions[input.user.role][input.action]
	namespaced(input.action)
	ns_ok
}

ns_ok if "*" in input.user.namespaces
ns_ok if input.resource.namespace in input.user.namespaces
