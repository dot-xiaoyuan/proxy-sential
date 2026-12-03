package store

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"

	"proxy-sentinel/internal/fingerprint"
)

func TestClaimAndCommitRecognitionBatch(t *testing.T) {
	db, mock, err := sqlmock.New(sqlmock.ValueConverterOption(passthroughConverter{}))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	s := &DBStore{pg: &PostgresStore{db: db}}

	mock.ExpectBegin()
	mock.ExpectExec(`SET LOCAL synchronous_commit = off`).WillReturnResult(sqlmock.NewResult(0, 0))
	mock.ExpectQuery(`FROM endpoint_recognition_jobs`).
		WithArgs(sqlmock.AnyArg(), 0, 16).
		WillReturnRows(sqlmock.NewRows([]string{"endpoint_id", "dirty_generation", "attempts", "lease_owner"}).
			AddRow("mac:aa:bb:cc:dd:ee:02", int64(3), 0, "worker-0:tok").
			AddRow("mac:aa:bb:cc:dd:ee:01", int64(2), 0, "worker-0:tok"))
	mock.ExpectCommit()

	jobs, err := s.claimRecognitionJobs(context.Background(), "worker-0", 16)
	if err != nil || len(jobs) != 2 {
		t.Fatalf("claimRecognitionJobs failed: jobs=%+v err=%v", jobs, err)
	}

	now := time.Now().UTC()
	firstSeen := now.Add(-time.Hour)
	results := []preparedRecognitionResult{
		{
			Job: recognitionJob{EndpointID: "mac:aa:bb:cc:dd:ee:02", DirtyGeneration: 3, LeaseOwner: "worker-0:tok", Timings: map[string]float64{"read_and_prepare_ms": 12}},
			// 无有效画像，应当从 summary 删除
		},
		{
			Job:  recognitionJob{EndpointID: "mac:aa:bb:cc:dd:ee:01", DirtyGeneration: 2, LeaseOwner: "worker-0:tok", Timings: map[string]float64{"read_and_prepare_ms": 18}},
			Item: &EndpointDeviceInventory{EndpointID: "mac:aa:bb:cc:dd:ee:01", DeviceType: "mobile", SourceMatches: []fingerprint.SourceMatch{{SourceID: "dhcp"}}},
			Row: &recognitionSummaryBatchRow{
				EndpointID:            "mac:aa:bb:cc:dd:ee:01",
				Brand:                 "Xiaomi",
				Model:                 "Redmi K80",
				OSFamily:              "Android",
				Role:                  "mobile",
				RecognitionConfidence: 0.9,
				Summary:               json.RawMessage(`{"device_type":"mobile"}`),
				FirstSeen:             &firstSeen,
				LastSeen:              &now,
				PrimaryMAC:            "aa:bb:cc:dd:ee:01",
				FilterBrand:           "Xiaomi",
				FilterOSFamily:        "Android",
				ListItem:              json.RawMessage(`{"endpoint_id":"mac:aa:bb:cc:dd:ee:01"}`),
			},
		},
	}

	mock.ExpectBegin()
	mock.ExpectExec(`SET LOCAL synchronous_commit = off`).WillReturnResult(sqlmock.NewResult(0, 0))
	mock.ExpectQuery(`SELECT endpoint_id FROM endpoint_recognition_jobs`).
		WithArgs(sqlmock.AnyArg(), "worker-0:tok").
		WillReturnRows(sqlmock.NewRows([]string{"endpoint_id"}).
			AddRow("mac:aa:bb:cc:dd:ee:01").
			AddRow("mac:aa:bb:cc:dd:ee:02"))
	mock.ExpectExec(`DELETE FROM endpoint_recognition_summary`).
		WithArgs(sqlmock.AnyArg()).
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectExec(`INSERT INTO endpoint_recognition_summary`).
		WithArgs(sqlmock.AnyArg()).
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectExec(`UPDATE endpoint_recognition_jobs j`).
		WithArgs(sqlmock.AnyArg(), "worker-0:tok").
		WillReturnResult(sqlmock.NewResult(0, 2))
	mock.ExpectCommit()

	committed, err := s.commitRecognitionBatch(context.Background(), "worker-0:tok", results)
	if err != nil || committed != 2 {
		t.Fatalf("commitRecognitionBatch failed: committed=%d err=%v", committed, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestCommitRecognitionBatchAbortsOnLeaseLoss(t *testing.T) {
	db, mock, err := sqlmock.New(sqlmock.ValueConverterOption(passthroughConverter{}))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	s := &DBStore{pg: &PostgresStore{db: db}}
	mock.ExpectBegin()
	mock.ExpectExec(`SET LOCAL synchronous_commit = off`).WillReturnResult(sqlmock.NewResult(0, 0))
	mock.ExpectQuery(`SELECT endpoint_id FROM endpoint_recognition_jobs`).
		WithArgs(sqlmock.AnyArg(), "worker-0:tok").
		WillReturnRows(sqlmock.NewRows([]string{"endpoint_id"}))
	mock.ExpectRollback()

	committed, err := s.commitRecognitionBatch(context.Background(), "worker-0:tok", []preparedRecognitionResult{
		{Job: recognitionJob{EndpointID: "ep-1", DirtyGeneration: 1, LeaseOwner: "worker-0:tok"}},
	})
	if err != errRecognitionLeaseLost || committed != 0 {
		t.Fatalf("expected lease loss abort, got committed=%d err=%v", committed, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestTouchRecognitionBeaconThrottlesConcurrentWorkers(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	s := &DBStore{pg: &PostgresStore{db: db}}
	// 10 秒窗口内仅允许一次异步心跳写入
	mock.ExpectBegin()
	mock.ExpectExec(`SET LOCAL synchronous_commit = off`).WillReturnResult(sqlmock.NewResult(0, 0))
	mock.ExpectExec(`INSERT INTO read_model_runtime_state`).WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectCommit()

	s.touchRecognitionBeacon(context.Background())
	s.touchRecognitionBeacon(context.Background())
	s.touchRecognitionBeacon(context.Background())

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}
