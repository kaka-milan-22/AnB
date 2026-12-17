package access

type RetrySafety uint8

const (
	NeverRetry RetrySafety = iota
	SafeRead
)

type Operation struct {
	RequiresApproval, MutatesState, ExposesPlaintext bool
	RequiresIsolation, RequiresAdministrator         bool
	AllowlistOnly, LocalOnly                         bool
	RetrySafety                                      RetrySafety
}

// Classify describes Bob's canonical operations. No implicit network capability.
func Classify(op string) (Operation, bool) {
	switch op {
	case "status", "list", "has", "metadata", "audit":
		return Operation{RetrySafety: SafeRead}, true
	case "gen":
		return Operation{LocalOnly: true}, true
	case "create":
		return Operation{MutatesState: true}, true
	case "exec":
		return Operation{AllowlistOnly: true}, true
	case "overwrite", "delete", "import":
		return Operation{RequiresApproval: true, MutatesState: true}, true
	case "reveal":
		return Operation{RequiresApproval: true, ExposesPlaintext: true}, true
	case "template", "write", "read", "scan", "redact", "shell", "run":
		return Operation{RequiresApproval: true, ExposesPlaintext: true, RequiresIsolation: true}, true
	case "policy-apply", "allowlist", "enroll", "sign-operator", "policy-upgrade", "rotate-master-key", "rotate-master-password", "migrate-aad", "revoke", "rotate", "migrate-v4", "trust-root":
		return Operation{RequiresAdministrator: true, MutatesState: true}, true
	}
	return Operation{}, false
}
