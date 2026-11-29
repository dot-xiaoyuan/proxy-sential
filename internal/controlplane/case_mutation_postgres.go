package controlplane

import (
	"context"
	"database/sql"
	"net/http"
	"sort"
)

// State transitions and appended history commit atomically under the target
// case row lock; unrelated cases and organization saves remain independent.
func (s *Server) mutateCasePostgres(w http.ResponseWriter, r *http.Request, id, operation string) {
	ctx, cancel := contextWithRequestTimeout(r.Context())
	defer cancel()
	tx, err := s.operations.db.BeginTx(ctx, nil)
	if err != nil {
		writeError(w, 503, "case_storage_failed", err.Error())
		return
	}
	defer tx.Rollback()
	item, err := readCaseWithinTransaction(ctx, tx, id, true)
	if err == sql.ErrNoRows {
		writeError(w, 404, "case_not_found", "case not found")
		return
	}
	if err != nil {
		writeError(w, 503, "case_storage_failed", err.Error())
		return
	}
	doc := emptyOperationsDocument()
	doc.Cases[id] = item
	state := &operationsState{db: s.operations.db, tx: tx, doc: doc, readView: true, recordBaseline: operationFingerprints(doc), recordVersionBaseline: operationRecordVersions(doc), caseVersionBaseline: map[string]string{id: item.UpdatedAt}, persistedHistory: map[[2]string]bool{}}
	for _, row := range item.Comments {
		state.persistedHistory[[2]string{"comment", row.CommentID}] = true
	}
	for _, row := range item.Timeline {
		state.persistedHistory[[2]string{"timeline", row.EventID}] = true
	}
	for _, row := range item.EvidenceHistory {
		state.persistedHistory[[2]string{"snapshot", row.SnapshotID}] = true
	}
	view := s.withOperationsView(state)
	view.mutateCase(w, r.WithContext(ctx), id, operation)
}

func (s *Server) mutateCasesBatchPostgres(w http.ResponseWriter, r *http.Request, caseIDs []string, operation, assigneeID string) {
	ctx, cancel := contextWithRequestTimeout(r.Context())
	defer cancel()
	tx, err := s.operations.db.BeginTx(ctx, nil)
	if err != nil {
		writeError(w, 503, "case_storage_failed", err.Error())
		return
	}
	defer tx.Rollback()

	// Deduplicate and lock case rows in deterministic ascending order to prevent
	// concurrent batch operations from deadlocking on overlapping case sets.
	sortedIDs := make([]string, 0, len(caseIDs))
	seenIDs := make(map[string]struct{}, len(caseIDs))
	for _, id := range caseIDs {
		if _, dup := seenIDs[id]; dup {
			continue
		}
		seenIDs[id] = struct{}{}
		sortedIDs = append(sortedIDs, id)
	}
	sort.Strings(sortedIDs)

	doc := emptyOperationsDocument()
	caseVersions := make(map[string]string, len(sortedIDs))
	persisted := make(map[[2]string]bool)
	for _, id := range sortedIDs {
		item, err := readCaseWithinTransaction(ctx, tx, id, true)
		if err == sql.ErrNoRows {
			writeError(w, http.StatusNotFound, "case_not_found", "case not found: "+id)
			return
		}
		if err != nil {
			writeError(w, 503, "case_storage_failed", err.Error())
			return
		}
		doc.Cases[id] = item
		caseVersions[id] = item.UpdatedAt
		for _, row := range item.Comments {
			persisted[[2]string{"comment", row.CommentID}] = true
		}
		for _, row := range item.Timeline {
			persisted[[2]string{"timeline", row.EventID}] = true
		}
		for _, row := range item.EvidenceHistory {
			persisted[[2]string{"snapshot", row.SnapshotID}] = true
		}
	}
	state := &operationsState{
		db:                    s.operations.db,
		tx:                    tx,
		doc:                   doc,
		readView:              true,
		recordBaseline:        operationFingerprints(doc),
		recordVersionBaseline: operationRecordVersions(doc),
		caseVersionBaseline:   caseVersions,
		persistedHistory:      persisted,
	}
	view := s.withOperationsView(state)
	view.applyCasesBatch(w, r.WithContext(ctx), caseIDs, operation, assigneeID)
}

func (s *Server) applyCaseDispositionByTargetPostgres(targetID, disposition, actor string) {
	ctx, cancel := contextWithRequestTimeout(context.Background())
	defer cancel()
	tx, err := s.operations.db.BeginTx(ctx, nil)
	if err != nil {
		return
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `SELECT case_id FROM risk_cases WHERE subject_id=$1 OR ip=$1 ORDER BY case_id`, targetID)
	if err != nil {
		return
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return
		}
		ids = append(ids, id)
	}
	rows.Close()
	if len(ids) == 0 {
		return
	}
	doc := emptyOperationsDocument()
	caseVersions := make(map[string]string, len(ids))
	persisted := make(map[[2]string]bool)
	for _, id := range ids {
		item, err := readCaseWithinTransaction(ctx, tx, id, true)
		if err != nil {
			return
		}
		doc.Cases[id] = item
		caseVersions[id] = item.UpdatedAt
		for _, row := range item.Comments {
			persisted[[2]string{"comment", row.CommentID}] = true
		}
		for _, row := range item.Timeline {
			persisted[[2]string{"timeline", row.EventID}] = true
		}
		for _, row := range item.EvidenceHistory {
			persisted[[2]string{"snapshot", row.SnapshotID}] = true
		}
	}
	state := &operationsState{
		db:                    s.operations.db,
		tx:                    tx,
		doc:                   doc,
		readView:              true,
		recordBaseline:        operationFingerprints(doc),
		recordVersionBaseline: operationRecordVersions(doc),
		caseVersionBaseline:   caseVersions,
		persistedHistory:      persisted,
	}
	view := s.withOperationsView(state)
	view.applyCaseDispositionByTarget(targetID, disposition, actor)
}
