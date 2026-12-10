package policy

import (
	"fmt"
	"sort"
	"time"
)

// shanghaiZone 固定为东八区（Asia/Shanghai），用于跨天自然日与错峰执行窗口计算。
var shanghaiZone = time.FixedZone("Asia/Shanghai", 8*3600)

// ExecutionWindow 定义策略动作允许下发的错峰执行时段窗口（基于 Asia/Shanghai 本地时间）。
type ExecutionWindow struct {
	StartMinute *int `json:"start_minute"`
	EndMinute   *int `json:"end_minute"`
}

// DeferWindowStatus 表示策略在跨天延迟观察期与错峰执行窗口下的计算状态。
type DeferWindowStatus struct {
	DeferObservationDays    int              `json:"defer_observation_days"`
	ObservedDays            []string         `json:"observed_days,omitempty"`
	ObservedDayCount        int              `json:"observed_day_count"`
	RequiredObservationDays int              `json:"required_observation_days"`
	DeferSatisfied          bool             `json:"defer_satisfied"`
	ExecutionWindow         *ExecutionWindow `json:"execution_window,omitempty"`
	ExecutionWindowLabel    string           `json:"execution_window_label,omitempty"`
	InExecutionWindow       bool             `json:"in_execution_window"`
	EstimatedExecuteAt      *time.Time       `json:"estimated_execute_at,omitempty"`
	RecordStatus            string           `json:"record_status,omitempty"`
}

// Configured 判断错峰执行窗口是否已配置起止时间。
func (w *ExecutionWindow) Configured() bool {
	return w != nil && w.StartMinute != nil && w.EndMinute != nil
}

// Validate 校验错峰执行窗口起止分钟数的合法性。
func (w *ExecutionWindow) Validate() error {
	if w == nil {
		return nil
	}
	if (w.StartMinute == nil) != (w.EndMinute == nil) {
		return fmt.Errorf("both execution window bounds required")
	}
	if w.StartMinute == nil {
		return nil
	}
	if *w.StartMinute < 0 || *w.StartMinute >= 1440 || *w.EndMinute < 0 || *w.EndMinute >= 1440 {
		return fmt.Errorf("invalid execution window minute")
	}
	if *w.StartMinute == *w.EndMinute {
		return fmt.Errorf("execution window start and end cannot be equal")
	}
	return nil
}

// Contains 判断指定时刻是否处于错峰执行窗口内；支持跨夜时段（如 23:00–07:00）。
func (w *ExecutionWindow) Contains(now time.Time) bool {
	if !w.Configured() {
		return true
	}
	local := now.In(shanghaiZone)
	minute := local.Hour()*60 + local.Minute()
	a, b := *w.StartMinute, *w.EndMinute
	if a <= b {
		return minute >= a && minute < b
	}
	return minute >= a || minute < b
}

// NextWindowStart 计算不早于 earliest 的最近可进入错峰执行窗口的时刻。
func (w *ExecutionWindow) NextWindowStart(earliest time.Time) time.Time {
	local := earliest.In(shanghaiZone)
	if !w.Configured() || w.Contains(local) {
		return local
	}
	dayStart := time.Date(local.Year(), local.Month(), local.Day(), 0, 0, 0, 0, shanghaiZone)
	candidate := dayStart.Add(time.Duration(*w.StartMinute) * time.Minute)
	if !candidate.After(local) {
		candidate = candidate.AddDate(0, 0, 1)
	}
	return candidate
}

// Label 返回人类可读的错峰执行窗口文本（如 "23:00–07:00" 或 "全天"）。
func (w *ExecutionWindow) Label() string {
	if !w.Configured() {
		return "全天"
	}
	return fmt.Sprintf("%02d:%02d–%02d:%02d", *w.StartMinute/60, *w.StartMinute%60, *w.EndMinute/60, *w.EndMinute%60)
}

// LocalDateKey 返回 Asia/Shanghai 时区下的自然日标识（YYYY-MM-DD）。
func LocalDateKey(t time.Time) string {
	return t.In(shanghaiZone).Format("2006-01-02")
}

// RecordObservedDay 将当前命中时间记录到跨天观察日列表，并按保留天数裁剪过期日期。
func RecordObservedDay(days []string, firstAt time.Time, now time.Time, retentionDays int) ([]string, time.Time) {
	if retentionDays <= 0 {
		retentionDays = 7
	}
	localNow := now.In(shanghaiZone)
	cutoffKey := localNow.AddDate(0, 0, -(retentionDays - 1)).Format("2006-01-02")
	todayKey := localNow.Format("2006-01-02")

	seen := make(map[string]bool, len(days)+1)
	kept := make([]string, 0, len(days)+1)
	for _, day := range days {
		if day >= cutoffKey && !seen[day] {
			seen[day] = true
			kept = append(kept, day)
		}
	}
	if !seen[todayKey] {
		kept = append(kept, todayKey)
	}
	sort.Strings(kept)

	cutoffTime := localNow.AddDate(0, 0, -retentionDays)
	if firstAt.IsZero() || firstAt.Before(cutoffTime) {
		firstAt = now
	}
	return kept, firstAt
}

// PruneObservedDays 按保留天数裁剪过期的观察自然日；若已全部过期则同步清空首次观察时间。
func PruneObservedDays(days []string, firstAt time.Time, now time.Time, retentionDays int) ([]string, time.Time) {
	if len(days) == 0 {
		return nil, time.Time{}
	}
	if retentionDays <= 0 {
		retentionDays = 7
	}
	localNow := now.In(shanghaiZone)
	cutoffKey := localNow.AddDate(0, 0, -(retentionDays - 1)).Format("2006-01-02")
	kept := make([]string, 0, len(days))
	seen := make(map[string]bool, len(days))
	for _, day := range days {
		if day >= cutoffKey && !seen[day] {
			seen[day] = true
			kept = append(kept, day)
		}
	}
	sort.Strings(kept)
	if len(kept) == 0 {
		return nil, time.Time{}
	}
	return kept, firstAt
}

// EvaluateDeferWindow 计算当前时刻下策略的跨天复验进度、错峰窗口命中状态及预计执行时间。
func EvaluateDeferWindow(p Definition, observedDays []string, firstObservedAt time.Time, now time.Time) DeferWindowStatus {
	requiredDays := 0
	if p.DeferObservationDays > 0 {
		requiredDays = p.DeferObservationDays + 1
	}

	// 去重并排序观察日列表，确保外部直接传入历史日期时计数稳定。
	seen := make(map[string]bool, len(observedDays))
	uniqueDays := make([]string, 0, len(observedDays))
	for _, d := range observedDays {
		if d != "" && !seen[d] {
			seen[d] = true
			uniqueDays = append(uniqueDays, d)
		}
	}
	sort.Strings(uniqueDays)

	minElapsed := time.Duration(0)
	deferSatisfied := true
	if p.DeferObservationDays > 0 {
		// 要求跨越至少 DeferObservationDays 个自然日（累计 DeferObservationDays+1 天）
		// 且经过至少 (DeferObservationDays*24 - 12) 小时，防止跨零点短时会话被误计为完整跨天复验。
		minElapsed = time.Duration(p.DeferObservationDays*24-12) * time.Hour
		deferSatisfied = len(uniqueDays) >= requiredDays && !firstObservedAt.IsZero() && now.Sub(firstObservedAt) >= minElapsed
	}

	inWindow := true
	windowLabel := "全天"
	var windowCopy *ExecutionWindow
	if p.ExecutionWindow != nil && p.ExecutionWindow.Configured() {
		inWindow = p.ExecutionWindow.Contains(now)
		windowLabel = p.ExecutionWindow.Label()
		s, e := *p.ExecutionWindow.StartMinute, *p.ExecutionWindow.EndMinute
		windowCopy = &ExecutionWindow{StartMinute: &s, EndMinute: &e}
	}

	var estimatedAt *time.Time
	if p.DeferObservationDays > 0 || (p.ExecutionWindow != nil && p.ExecutionWindow.Configured()) {
		earliest := now.In(shanghaiZone)
		if p.DeferObservationDays > 0 && !deferSatisfied {
			remainingDays := requiredDays - len(uniqueDays)
			if remainingDays > 0 {
				todayStart := time.Date(earliest.Year(), earliest.Month(), earliest.Day(), 0, 0, 0, 0, shanghaiZone)
				targetDay := todayStart.AddDate(0, 0, remainingDays)
				if targetDay.After(earliest) {
					earliest = targetDay
				}
			}
			anchor := firstObservedAt
			if anchor.IsZero() {
				anchor = now
			}
			minDoneAt := anchor.In(shanghaiZone).Add(minElapsed)
			if minDoneAt.After(earliest) {
				earliest = minDoneAt
			}
		}
		if p.ExecutionWindow != nil && p.ExecutionWindow.Configured() {
			earliest = p.ExecutionWindow.NextWindowStart(earliest)
		}
		t := earliest
		estimatedAt = &t
	}

	recordStatus := ""
	if p.RecordOnly || p.Mode == "observe" {
		recordStatus = "仅记录、未执行"
	}

	return DeferWindowStatus{
		DeferObservationDays:    p.DeferObservationDays,
		ObservedDays:            uniqueDays,
		ObservedDayCount:        len(uniqueDays),
		RequiredObservationDays: requiredDays,
		DeferSatisfied:          deferSatisfied,
		ExecutionWindow:         windowCopy,
		ExecutionWindowLabel:    windowLabel,
		InExecutionWindow:       inWindow,
		EstimatedExecuteAt:      estimatedAt,
		RecordStatus:            recordStatus,
	}
}
