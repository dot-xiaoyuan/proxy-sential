package policy

// 集中定义策略执行与阶段生命周期状态常量，避免判定与投递链路出现隐式字符串漂移。
const (
	StatusPending          = "pending"
	StatusObserving        = "observing"
	StatusWaitingWindow    = "waiting_window"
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
