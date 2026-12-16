package controlplane

import (
	"context"
	"errors"
	"fmt"
	"log"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

// 仅输出固定标签、五位 SQLSTATE 与经字符白名单校验的 PG 约束名，
// 严禁将请求 ID、账号信息或原始驱动错误文本写入诊断日志。
var identityInboxFailureLogs apiSlowLogLimiter

func logIdentityInboxFailure(stage string, elapsed time.Duration, err error) {
	observeIdentityInboxFailure(&identityInboxFailureLogs, time.Now(), stage, elapsed, err, func(line string) { log.Print(line) })
}

func observeIdentityInboxFailure(limiter *apiSlowLogLimiter, now time.Time, stage string, elapsed time.Duration, err error, emit func(string)) {
	switch stage {
	case "lookup", "accept":
	default:
		stage = "other"
	}
	if !limiter.allow(now, stage) {
		return
	}
	var postgresError interface{ SQLState() string }
	sqlState := "none"
	if errors.As(err, &postgresError) && validIdentitySQLState(postgresError.SQLState()) {
		sqlState = postgresError.SQLState()
	}
	constraintName := "none"
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && validIdentityConstraintName(pgErr.ConstraintName) {
		constraintName = pgErr.ConstraintName
	}
	if elapsed < 0 {
		elapsed = 0
	}
	emit(fmt.Sprintf("identity_inbox_failed stage=%s status=503 duration_ms=%d deadline=%t sqlstate=%s constraint=%s",
		stage, elapsed.Milliseconds(), errors.Is(err, context.DeadlineExceeded), sqlState, constraintName))
}

func validIdentitySQLState(value string) bool {
	if len(value) != 5 {
		return false
	}
	for _, ch := range value {
		if ch < '0' || ch > '9' && (ch < 'A' || ch > 'Z') {
			return false
		}
	}
	return true
}

func validIdentityConstraintName(value string) bool {
	if len(value) == 0 || len(value) > 64 {
		return false
	}
	for _, ch := range value {
		if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '_' {
			continue
		}
		return false
	}
	return true
}
