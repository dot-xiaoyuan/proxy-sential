package store

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
)

func TestConfirmedSharedCacheSkipsNonConfirmedDevices(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	s := &DBStore{pg: &PostgresStore{db: db}}
	// 首次刷新查询一次已确认共享集合
	mock.ExpectQuery(`SELECT DISTINCT coalesce\(endpoint_id,''\),coalesce\(host\(ip\),''\)`).
		WillReturnRows(sqlmock.NewRows([]string{"endpoint_id", "ip"}).
			AddRow("ep-confirmed", "10.1.2.3"))

	// 命中已确认终端
	mayHave, cached := s.mayHaveConfirmedSharedObservation(context.Background(), "ep-confirmed", "")
	if !mayHave || !cached {
		t.Fatalf("expected confirmed endpoint hit, got mayHave=%v cached=%v", mayHave, cached)
	}
	// 普通未确认终端直接走内存缓存跳过数据库查询
	mayHave, cached = s.mayHaveConfirmedSharedObservation(context.Background(), "ep-ordinary", "")
	if mayHave || !cached {
		t.Fatalf("expected ordinary endpoint fast-path skip, got mayHave=%v cached=%v", mayHave, cached)
	}
	// 仅按 IP 查询时，已确认 IP 命中、普通 IP 跳过
	mayHave, cached = s.mayHaveConfirmedSharedObservation(context.Background(), "", "10.1.2.3")
	if !mayHave || !cached {
		t.Fatalf("expected confirmed IP hit, got mayHave=%v cached=%v", mayHave, cached)
	}
	mayHave, cached = s.mayHaveConfirmedSharedObservation(context.Background(), "", "10.9.9.9")
	if mayHave || !cached {
		t.Fatalf("expected ordinary IP fast-path skip, got mayHave=%v cached=%v", mayHave, cached)
	}

	// 失效后再次触发刷新
	s.invalidateConfirmedSharedCache()
	mock.ExpectQuery(`SELECT DISTINCT coalesce\(endpoint_id,''\),coalesce\(host\(ip\),''\)`).
		WillReturnRows(sqlmock.NewRows([]string{"endpoint_id", "ip"}).
			AddRow("ep-new", "10.2.3.4"))
	mayHave, cached = s.mayHaveConfirmedSharedObservation(context.Background(), "ep-new", "")
	if !mayHave || !cached {
		t.Fatalf("expected refreshed endpoint hit, got mayHave=%v cached=%v", mayHave, cached)
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestConfirmedSharedCacheFailsOpenOnQueryError(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	s := &DBStore{pg: &PostgresStore{db: db}}
	mock.ExpectQuery(`SELECT DISTINCT coalesce\(endpoint_id,''\),coalesce\(host\(ip\),''\)`).
		WillReturnError(errors.New("temporary db error"))

	mayHave, cached := s.mayHaveConfirmedSharedObservation(context.Background(), "ep-any", "")
	if !mayHave || cached {
		t.Fatalf("expected fail-open (true, false) on refresh error, got mayHave=%v cached=%v", mayHave, cached)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestConfirmedSharedCacheLoadSharedProfileSourcesSkipsQuery(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	s := &DBStore{pg: &PostgresStore{db: db}}
	// router_assessments 无记录
	mock.ExpectQuery(`FROM router_assessments`).WillReturnRows(
		sqlmock.NewRows([]string{"assessment", "first_seen", "last_seen", "expires_at"}),
	)
	// discovery_observation_latest 无记录
	mock.ExpectQuery(`FROM discovery_identity_links`).WillReturnRows(
		sqlmock.NewRows([]string{"data", "observed_at", "valid_until"}),
	)
	// 仅查一次已确认集合缓存（空集），不再执行按 endpoint_id 查 shared_behavior_observations
	mock.ExpectQuery(`SELECT DISTINCT coalesce\(endpoint_id,''\),coalesce\(host\(ip\),''\)`).
		WillReturnRows(sqlmock.NewRows([]string{"endpoint_id", "ip"}))

	src, err := s.loadSharedProfileSources(context.Background(), sharedDeviceProfileJob{
		EndpointID: "ep-ordinary-1",
		IP:         "10.8.8.8",
	}, false, time.Now().Add(-time.Hour))
	if err != nil {
		t.Fatalf("loadSharedProfileSources failed: %v", err)
	}
	if src.Shared != nil {
		t.Fatalf("expected nil shared source, got %+v", src.Shared)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}
