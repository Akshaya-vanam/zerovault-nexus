'use strict';

// Mirrors policies/authz.rego so the in-process engine and the OPA bundle stay consistent.
const ROLE_ACTIONS = {
  admin: ['secret:read', 'secret:write', 'secret:delete', 'lease:revoke', 'audit:read'],
  writer: ['secret:read', 'secret:write'],
  reader: ['secret:read'],
  auditor: ['audit:read'],
};

/**
 * user: { id, role, namespaces: string[] }  (namespaces may contain '*')
 * Returns { allow, reason }. Default deny.
 */
function evaluate(user, action, resource = {}) {
  if (!user || !user.role) return { allow: false, reason: 'no identity' };
  const actions = ROLE_ACTIONS[user.role];
  if (!actions) return { allow: false, reason: `unknown role ${user.role}` };
  if (!actions.includes(action)) return { allow: false, reason: `role ${user.role} lacks ${action}` };
  if (action.startsWith('secret:') || action === 'lease:revoke') {
    const ns = user.namespaces || [];
    if (!ns.includes('*') && !ns.includes(resource.namespace)) {
      return { allow: false, reason: `no access to namespace ${resource.namespace}` };
    }
  }
  return { allow: true, reason: 'ok' };
}

module.exports = { evaluate, ROLE_ACTIONS };
