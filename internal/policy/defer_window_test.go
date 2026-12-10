package policy

import (
	"testing"
	"time"
)

func shanghaiTime(year int, month time.Month, day, hour, minute int) time.Time {
	return time.Date(year, month, day, hour, minute, 0, 0, shanghaiZone)
}

func TestDeferObservationPeriodCrossDayAccumulation(t *testing.T) {
	t.Parallel()

	limit := 0
	p := Definition{
		ID:                   "defer-2d",
		Name:                 "跨天复验策略",
		Enabled:              true,
		Mode:                 "automatic",
		Trigger:              "quota_exceeded",
		ActionModel:          "dpi-strategy/v1",
		Limits:               Limits{Total: &limit},
		RecoverySeconds:      60,
		CooldownSeconds:      60,
		DeferObservationDays: 2,
		Stages:               []Stage{{Action: "disconnect", ConnectorID: "c1"}},
	}
	in := Input{AccountID: "stu-001", Known: true, Violated: true}

	// 第 1 天下午命中，处于延迟观察期，不得下发。
	day1 := shanghaiTime(2026, 12, 10, 14, 0)
	d1 := Advance(p, Execution{}, in, day1)
	if d1.Intent != nil || d1.Execution.State != StatusObserving || d1.Execution.DeferSatisfied {
		t.Fatalf("第 1 天应处于观察期且不下发: intent=%+v state=%s", d1.Intent, d1.Execution.State)
	}
	if len(d1.Execution.ObservedDays) != 1 || d1.Execution.ObservedDays[0] != "2026-12-10" {
		t.Fatalf("第 1 天观察日记录异常: %+v", d1.Execution.ObservedDays)
	}
	if d1.Execution.EstimatedExecuteAt == nil || LocalDateKey(*d1.Execution.EstimatedExecuteAt) != "2026-12-12" {
		t.Fatalf("预计执行时间应为第 3 天 (2026-12-12): %+v", d1.Execution.EstimatedExecuteAt)
	}

	// 第 1 天夜间短时下线恢复后，第 2 天再次命中，第 1 天的观察记录必须保留并累加。
	clearAt := shanghaiTime(2026, 12, 10, 22, 0)
	ex := Advance(p, d1.Execution, Input{AccountID: "stu-001", Known: true, Violated: false}, clearAt).Execution
	ex = Advance(p, ex, Input{AccountID: "stu-001", Known: true, Violated: false}, clearAt.Add(2*time.Minute)).Execution
	if ex.State != "recovered" || len(ex.ObservedDays) != 1 {
		t.Fatalf("观察期内恢复应保留累计观察日: state=%s days=%+v", ex.State, ex.ObservedDays)
	}

	day2 := shanghaiTime(2026, 12, 11, 15, 0)
	d2 := Advance(p, ex, in, day2)
	if d2.Intent != nil || d2.Execution.State != StatusObserving || d2.Execution.DeferSatisfied {
		t.Fatalf("第 2 天尚未达到 2 天延迟复验条件，不应下发: %+v", d2)
	}
	if len(d2.Execution.ObservedDays) != 2 {
		t.Fatalf("应累计 2 个观察日: %+v", d2.Execution.ObservedDays)
	}

	// 第 3 天凌晨 02:00（距首次命中满 36 小时且累计 3 个自然日），满足条件后触发下发。
	day3 := shanghaiTime(2026, 12, 12, 2, 0)
	d3 := Advance(p, d2.Execution, in, day3)
	if d3.Intent == nil || d3.Execution.State != "pending_action" || !d3.Execution.DeferSatisfied {
		t.Fatalf("第 3 天应完成跨天复验并触发动作: intent=%+v state=%s defer=%v", d3.Intent, d3.Execution.State, d3.Execution.DeferSatisfied)
	}
}

func TestDeferObservationRejectsShortMidnightCrossing(t *testing.T) {
	t.Parallel()

	limit := 0
	p := Definition{
		ID:                   "defer-1d",
		Name:                 "1天延迟复验",
		Enabled:              true,
		Mode:                 "automatic",
		Trigger:              "quota_exceeded",
		Limits:               Limits{Total: &limit},
		DeferObservationDays: 1,
		Stages:               []Stage{{Action: "disconnect", ConnectorID: "c1"}},
	}
	in := Input{AccountID: "stu-002", Known: true, Violated: true}

	beforeMidnight := shanghaiTime(2026, 12, 10, 23, 55)
	d1 := Advance(p, Execution{}, in, beforeMidnight)
	afterMidnight := shanghaiTime(2026, 12, 11, 0, 5)
	d2 := Advance(p, d1.Execution, in, afterMidnight)
	if d2.Intent != nil || d2.Execution.DeferSatisfied {
		t.Fatalf("跨零点仅 10 分钟不应视为完成 1 天延迟观察: %+v", d2)
	}

	laterNextDay := shanghaiTime(2026, 12, 11, 12, 5)
	d3 := Advance(p, d2.Execution, in, laterNextDay)
	if d3.Intent == nil || !d3.Execution.DeferSatisfied {
		t.Fatalf("次日满 12 小时且跨自然日复验后应允许触发: %+v", d3)
	}
}

func TestStaggeredExecutionWindowOvernightGating(t *testing.T) {
	t.Parallel()

	limit := 0
	p := Definition{
		ID:              "night-window",
		Name:            "夜间错峰下线",
		Enabled:         true,
		Mode:            "automatic",
		Trigger:         "quota_exceeded",
		ActionModel:     "dpi-strategy/v1",
		Limits:          Limits{Total: &limit},
		ExecutionWindow: &ExecutionWindow{StartMinute: intp(23 * 60), EndMinute: intp(7 * 60)},
		Stages:          []Stage{{Action: "disconnect", ConnectorID: "c1"}},
	}
	in := Input{AccountID: "stu-003", Known: true, Violated: true}

	// 白天 14:30 命中，允许评估并进入 waiting_window，预计执行时间为当晚 23:00。
	daytime := shanghaiTime(2026, 12, 10, 14, 30)
	d1 := Advance(p, Execution{}, in, daytime)
	if d1.Intent != nil || d1.Execution.State != StatusWaitingWindow || d1.Execution.InExecutionWindow {
		t.Fatalf("白天高峰期不应下发动作，应进入 waiting_window: intent=%+v state=%s", d1.Intent, d1.Execution.State)
	}
	wantEst := shanghaiTime(2026, 12, 10, 23, 0)
	if d1.Execution.EstimatedExecuteAt == nil || !d1.Execution.EstimatedExecuteAt.Equal(wantEst) {
		t.Fatalf("预计执行时间不符: got=%v want=%v", d1.Execution.EstimatedExecuteAt, wantEst)
	}

	// 23:00 窗口开启，允许下发。
	night := shanghaiTime(2026, 12, 10, 23, 0)
	d2 := Advance(p, d1.Execution, in, night)
	if d2.Intent == nil || d2.Execution.State != "pending_action" || !d2.Execution.InExecutionWindow {
		t.Fatalf("进入 23:00–07:00 夜间窗口后应正常下发: intent=%+v state=%s", d2.Intent, d2.Execution.State)
	}
}

func TestDeferAndWindowCombinedAndClearedAfterEnforcementRecovery(t *testing.T) {
	t.Parallel()

	limit := 0
	p := Definition{
		ID:                   "defer-and-night",
		Name:                 "1天复验+夜间错峰",
		Enabled:              true,
		Mode:                 "automatic",
		Trigger:              "quota_exceeded",
		Limits:               Limits{Total: &limit},
		RecoverySeconds:      60,
		DeferObservationDays: 1,
		ExecutionWindow:      &ExecutionWindow{StartMinute: intp(23 * 60), EndMinute: intp(7 * 60)},
		Stages:               []Stage{{Action: "disconnect", ConnectorID: "c1"}},
	}
	in := Input{AccountID: "stu-004", Known: true, Violated: true}

	// 第 1 天 10:00 命中 -> observing，预计执行时间为第 2 天 23:00（因 10:00+12h=22:00，第 2 天 00:00 已在 23:00-07:00 窗口内）。
	d1 := Advance(p, Execution{}, in, shanghaiTime(2026, 12, 10, 10, 0))
	if d1.Execution.State != StatusObserving {
		t.Fatalf("第 1 天应处于 observing, got=%s", d1.Execution.State)
	}
	if d1.Execution.EstimatedExecuteAt == nil || !d1.Execution.EstimatedExecuteAt.Equal(shanghaiTime(2026, 12, 11, 0, 0)) {
		t.Fatalf("预计最早可进入跨夜窗口时刻应为 2026-12-11 00:00, got=%v", d1.Execution.EstimatedExecuteAt)
	}

	// 第 2 天 10:00 复验 -> 跨天条件满足但处于白天非错峰时段 -> waiting_window，预计当晚 23:00。
	d2 := Advance(p, d1.Execution, in, shanghaiTime(2026, 12, 11, 10, 0))
	if d2.Intent != nil || d2.Execution.State != StatusWaitingWindow || !d2.Execution.DeferSatisfied || d2.Execution.InExecutionWindow {
		t.Fatalf("第 2 天白天应进入 waiting_window: %+v", d2.Execution)
	}
	if d2.Execution.EstimatedExecuteAt == nil || !d2.Execution.EstimatedExecuteAt.Equal(shanghaiTime(2026, 12, 11, 23, 0)) {
		t.Fatalf("预计执行时间应顺延至 2026-12-11 23:00, got=%v", d2.Execution.EstimatedExecuteAt)
	}

	// 第 2 天 23:05 -> 下发动作。
	d3 := Advance(p, d2.Execution, in, shanghaiTime(2026, 12, 11, 23, 5))
	if d3.Intent == nil || d3.Execution.State != "pending_action" {
		t.Fatalf("夜间窗口内应下发动作: %+v", d3)
	}

	// 执行完成后恢复，应清空本轮累计观察日，防止下一轮直接跳过观察期。
	ex := d3.Execution
	ex.Stages[0].Status = "succeeded"
	ex = Advance(p, ex, Input{AccountID: "stu-004", Known: true, Violated: false}, shanghaiTime(2026, 12, 11, 23, 10)).Execution
	ex = Advance(p, ex, Input{AccountID: "stu-004", Known: true, Violated: false}, shanghaiTime(2026, 12, 11, 23, 12)).Execution
	if ex.State != "recovered" || len(ex.ObservedDays) != 0 || !ex.FirstObservedAt.IsZero() {
		t.Fatalf("处置后恢复应重置观察日积累: %+v", ex)
	}
}
