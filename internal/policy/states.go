package policy

// Execution and stage lifecycle states defined centrally to prevent implicit
// string-literal drift across policy evaluation and action delivery.
const (
	StatusPending          = "pending"
	StatusAwaitingApproval = "awaiting_approval"
	StatusRunning          = "running"
	StatusSucceeded        = "succeeded"
	StatusCompleted        = "completed"
	StatusFailed           = "failed"
	StatusCancelled        = "cancelled"
	StatusRevoked          = "revoked"
	StatusRecorded         = "recorded"
)

func IsTerminalExecutionStatus(status string) bool {
	switch status {
	case StatusSucceeded, StatusCompleted, StatusFailed, StatusCancelled, StatusRevoked, StatusRecorded:
		return true
	default:
		return false
	}
}
