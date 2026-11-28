
package zero_trust.authz

import rego.v1

default allow := false

# Administrators may perform any action on any service.
allow if {
    input.subject.role == "admin"
}

# Developers may read or write approved application services.
allow if {
    input.subject.role == "developer"
    input.action == "read"
    input.resource.service in {"payment", "inventory"}
}

allow if {
    input.subject.role == "developer"
    input.action == "write"
    input.resource.service == "inventory"
}

# Guest users may only read public resources.
allow if {
    input.subject.role == "guest"
    input.action == "read"
    input.resource.service == "public"
}

# Service accounts have read-only access to approved services.
allow if {
    input.subject.role == "service"
    input.action == "read"
    input.resource.service in {"payment", "inventory"}
}
