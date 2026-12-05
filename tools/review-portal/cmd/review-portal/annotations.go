package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Annotation 表示同事在某个页面元素上提交的一条标注与意见。
type Annotation struct {
	ID             string  `json:"id"`
	RoutePath      string  `json:"route_path"`
	RouteQuery     string  `json:"route_query"`
	PageTitle      string  `json:"page_title"`
	Selector       string  `json:"selector"`
	TargetText     string  `json:"target_text"`
	XPercent       float64 `json:"x_percent"`
	YPercent       float64 `json:"y_percent"`
	Category       string  `json:"category"`
	Comment        string  `json:"comment"`
	Status         string  `json:"status"` // open | in_progress | resolved
	ResolutionNote string  `json:"resolution_note,omitempty"`
	AuthorUsername string  `json:"author_username"`
	AuthorName     string  `json:"author_name"`
	CreatedAt      string  `json:"created_at"`
	UpdatedAt      string  `json:"updated_at"`
	ResolvedAt     string  `json:"resolved_at,omitempty"`
	ResolvedBy     string  `json:"resolved_by,omitempty"`
}

type AnnotationSummary struct {
	Total      int            `json:"total"`
	Open       int            `json:"open"`
	InProgress int            `json:"in_progress"`
	Resolved   int            `json:"resolved"`
	ByPage     map[string]int `json:"by_page"`
}

type AnnotationStore struct {
	path string

	mu    sync.RWMutex
	items []Annotation
}

func NewAnnotationStore(path string) (*AnnotationStore, error) {
	s := &AnnotationStore{path: path, items: []Annotation{}}
	if err := s.load(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *AnnotationStore) load() error {
	raw, err := os.ReadFile(s.path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return nil
	}
	var loaded []Annotation
	if err := json.Unmarshal(raw, &loaded); err != nil {
		return err
	}
	s.items = loaded
	return nil
}

func (s *AnnotationStore) saveLocked() error {
	if err := os.MkdirAll(filepath.Dir(s.path), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(s.items, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

func (s *AnnotationStore) List(routePath, status, author string) ([]Annotation, AnnotationSummary) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	summary := AnnotationSummary{ByPage: make(map[string]int)}
	filtered := make([]Annotation, 0, len(s.items))

	for _, it := range s.items {
		summary.Total++
		switch it.Status {
		case "in_progress":
			summary.InProgress++
		case "resolved":
			summary.Resolved++
		default:
			summary.Open++
		}
		pageKey := it.PageTitle
		if pageKey == "" {
			pageKey = it.RoutePath
		}
		summary.ByPage[pageKey]++

		if routePath != "" && it.RoutePath != routePath {
			continue
		}
		if status != "" && status != "all" && it.Status != status {
			continue
		}
		if author != "" && it.AuthorUsername != author {
			continue
		}
		filtered = append(filtered, it)
	}

	sort.Slice(filtered, func(i, j int) bool {
		return filtered[i].CreatedAt > filtered[j].CreatedAt
	})
	return filtered, summary
}

func (s *AnnotationStore) Create(a Annotation) (Annotation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	buf := make([]byte, 4)
	_, _ = rand.Read(buf)
	now := time.Now().Format(time.RFC3339)
	a.ID = "ann_" + hex.EncodeToString(buf)
	if a.Status == "" {
		a.Status = "open"
	}
	if a.Category == "" {
		a.Category = "术语看不懂"
	}
	a.CreatedAt = now
	a.UpdatedAt = now
	s.items = append(s.items, a)
	if err := s.saveLocked(); err != nil {
		return Annotation{}, err
	}
	return a, nil
}

func (s *AnnotationStore) Update(id string, actor ReviewUser, patch struct {
	Comment        *string `json:"comment"`
	Category       *string `json:"category"`
	Status         *string `json:"status"`
	ResolutionNote *string `json:"resolution_note"`
}) (Annotation, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	for i := range s.items {
		if s.items[i].ID != id {
			continue
		}
		it := &s.items[i]
		isOwner := strings.EqualFold(it.AuthorUsername, actor.Username)
		if !actor.IsAdmin && !isOwner {
			return Annotation{}, http.StatusForbidden, fmt.Errorf("仅管理员或标注本人可修改")
		}
		if (patch.Status != nil || patch.ResolutionNote != nil) && !actor.IsAdmin {
			return Annotation{}, http.StatusForbidden, fmt.Errorf("仅管理员可更新整改状态与处理说明")
		}
		if patch.Comment != nil {
			trimmed := strings.TrimSpace(*patch.Comment)
			if trimmed == "" {
				return Annotation{}, http.StatusBadRequest, fmt.Errorf("标注意见不能为空")
			}
			it.Comment = trimmed
		}
		if patch.Category != nil && strings.TrimSpace(*patch.Category) != "" {
			it.Category = strings.TrimSpace(*patch.Category)
		}
		now := time.Now().Format(time.RFC3339)
		if patch.Status != nil {
			st := strings.TrimSpace(*patch.Status)
			if st != "open" && st != "in_progress" && st != "resolved" {
				return Annotation{}, http.StatusBadRequest, fmt.Errorf("无效状态: %s", st)
			}
			it.Status = st
			if st == "resolved" {
				it.ResolvedAt = now
				it.ResolvedBy = actor.DisplayName
			} else {
				it.ResolvedAt = ""
				it.ResolvedBy = ""
			}
		}
		if patch.ResolutionNote != nil {
			it.ResolutionNote = strings.TrimSpace(*patch.ResolutionNote)
		}
		it.UpdatedAt = now
		if err := s.saveLocked(); err != nil {
			return Annotation{}, http.StatusInternalServerError, err
		}
		return *it, http.StatusOK, nil
	}
	return Annotation{}, http.StatusNotFound, fmt.Errorf("未找到标注 %s", id)
}

func (s *AnnotationStore) Delete(id string, actor ReviewUser) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	for i := range s.items {
		if s.items[i].ID != id {
			continue
		}
		if !actor.IsAdmin && !strings.EqualFold(s.items[i].AuthorUsername, actor.Username) {
			return http.StatusForbidden, fmt.Errorf("仅管理员或标注本人可删除")
		}
		s.items = append(s.items[:i], s.items[i+1:]...)
		if err := s.saveLocked(); err != nil {
			return http.StatusInternalServerError, err
		}
		return http.StatusOK, nil
	}
	return http.StatusNotFound, fmt.Errorf("未找到标注 %s", id)
}

func (s *AnnotationStore) ExportMarkdown() string {
	items, summary := s.List("", "all", "")
	var b strings.Builder
	b.WriteString("# Proxy Sentinel 页面文案与体验标注清单\n\n")
	b.WriteString(fmt.Sprintf("- 导出时间：%s\n", time.Now().Format("2006-01-02 15:04:05")))
	b.WriteString(fmt.Sprintf("- 统计总览：共 **%d** 条（待处理 %d / 处理中 %d / 已解决 %d）\n\n",
		summary.Total, summary.Open, summary.InProgress, summary.Resolved))
	if len(items) == 0 {
		b.WriteString("暂无标注记录。\n")
		return b.String()
	}
	b.WriteString("| 编号 | 状态 | 页面 | 类型 | 原文摘录 | 同事意见 | 标注人 | 处理说明 |\n")
	b.WriteString("| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |\n")
	statusLabel := map[string]string{"open": "待处理", "in_progress": "处理中", "resolved": "已解决"}
	escape := func(v string) string {
		v = strings.ReplaceAll(v, "\n", " ")
		v = strings.ReplaceAll(v, "|", "\\|")
		return v
	}
	for _, it := range items {
		page := it.PageTitle
		if page == "" {
			page = it.RoutePath
		}
		b.WriteString(fmt.Sprintf("| `%s` | %s | %s (`%s%s`) | %s | %s | %s | %s | %s |\n",
			it.ID,
			statusLabel[it.Status],
			escape(page),
			escape(it.RoutePath),
			escape(it.RouteQuery),
			escape(it.Category),
			escape(it.TargetText),
			escape(it.Comment),
			escape(it.AuthorName),
			escape(it.ResolutionNote),
		))
	}
	return b.String()
}
