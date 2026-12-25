package cyberengine
import rego.v1

default allow := false

allow if {
    input.environment == "isolated"
    input.action in {"temporary_gate", "ticket"}
    input.state == "approved"
    input.approver != input.requester
    input.approver != ""
    input.expires > time.now_ns() / 1000000000
}
