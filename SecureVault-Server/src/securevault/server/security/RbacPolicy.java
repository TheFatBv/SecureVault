package securevault.server.security;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import securevault.server.domain.RoleName;

/**
 * Server-side Role-Based Access Control (RBAC) policy matching {@code TCP_PROTOCOL_CONTRACT.md}.
 */
public final class RbacPolicy {

    public static final String ACTION_AUTH_LOGIN = "AUTH_LOGIN";
    public static final String ACTION_AUTH_VERIFY_MFA = "AUTH_VERIFY_MFA";
    public static final String ACTION_AUTH_LOGOUT = "AUTH_LOGOUT";
    public static final String ACTION_AUTH_REQUEST_STEP_UP_MFA = "AUTH_REQUEST_STEP_UP_MFA";
    public static final String ACTION_ORDER_CREATE = "ORDER_CREATE";
    public static final String ACTION_ORDER_LIST_PENDING = "ORDER_LIST_PENDING";
    public static final String ACTION_ORDER_GET_DETAIL = "ORDER_GET_DETAIL";
    public static final String ACTION_ORDER_DECIDE = "ORDER_DECIDE";
    public static final String ACTION_AUDIT_GET_LOGS = "AUDIT_GET_LOGS";
    public static final String ACTION_AUDIT_VERIFY_CHAIN = "AUDIT_VERIFY_CHAIN";

    private static final Set<String> PUBLIC_ACTIONS = Collections.unmodifiableSet(
            new HashSet<>(Arrays.asList(ACTION_AUTH_LOGIN, ACTION_AUTH_VERIFY_MFA))
    );

    private static final Map<String, Set<String>> ACTION_ROLES = buildRoleMatrix();

    private RbacPolicy() {
    }

    private static Map<String, Set<String>> buildRoleMatrix() {
        Map<String, Set<String>> map = new HashMap<>();
        Set<String> allRoles = unmodifiableSet(RoleName.OPERATOR, RoleName.AUTHORIZER, RoleName.AUDITOR);
        map.put(ACTION_AUTH_LOGOUT, allRoles);
        map.put(ACTION_AUTH_REQUEST_STEP_UP_MFA, unmodifiableSet(RoleName.AUTHORIZER));
        map.put(ACTION_ORDER_CREATE, unmodifiableSet(RoleName.OPERATOR));
        map.put(ACTION_ORDER_LIST_PENDING, unmodifiableSet(RoleName.AUTHORIZER));
        map.put(ACTION_ORDER_GET_DETAIL, unmodifiableSet(RoleName.OPERATOR, RoleName.AUTHORIZER));
        map.put(ACTION_ORDER_DECIDE, unmodifiableSet(RoleName.AUTHORIZER));
        map.put(ACTION_AUDIT_GET_LOGS, unmodifiableSet(RoleName.AUDITOR));
        map.put(ACTION_AUDIT_VERIFY_CHAIN, unmodifiableSet(RoleName.AUDITOR));
        return Collections.unmodifiableMap(map);
    }

    private static Set<String> unmodifiableSet(String... roles) {
        return Collections.unmodifiableSet(new HashSet<>(Arrays.asList(roles)));
    }

    public static boolean isPublicAction(String action) {
        return action != null && PUBLIC_ACTIONS.contains(action);
    }

    public static boolean isKnownAction(String action) {
        return action != null && (PUBLIC_ACTIONS.contains(action) || ACTION_ROLES.containsKey(action));
    }

    public static boolean isRoleAllowed(String action, String role) {
        if (action == null || role == null) {
            return false;
        }
        Set<String> allowed = ACTION_ROLES.get(action);
        return allowed != null && allowed.contains(role);
    }
}
