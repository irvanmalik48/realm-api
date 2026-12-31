package test

import (
	"context"
	"errors"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/irvanmalik48/realm-api/internal/database"
	"github.com/irvanmalik48/realm-api/internal/model"
	"github.com/irvanmalik48/realm-api/internal/queue"
	"github.com/irvanmalik48/realm-api/internal/repository"
	"github.com/irvanmalik48/realm-api/internal/service"
)

// TestPasteRepositoryIntegration runs against a real Postgres when
// REALM_TEST_DATABASE_URL is set.
func TestPasteRepositoryIntegration(t *testing.T) {
	dsn := os.Getenv("REALM_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("REALM_TEST_DATABASE_URL not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	db, err := database.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close) // runs after the row cleanups below

	repo := repository.NewPasteRepository(db)
	svc := service.NewPasteService(repo)
	marker := uuid.NewString()[:8]
	create := func(req model.CreatePasteRequest) *model.Paste {
		t.Helper()
		paste := createTestPaste(t, svc, &req, nil)
		t.Cleanup(func() { _, _ = db.Pool.Exec(context.Background(), `DELETE FROM pastes WHERE slug = $1`, paste.Slug) })
		return paste
	}

	t.Run("one reader burns the paste", func(t *testing.T) {
		paste := create(model.CreatePasteRequest{Content: "once", TTL: "burn"})
		var wins atomic.Int32
		var wg sync.WaitGroup
		for range 10 {
			wg.Go(func() {
				if _, err := svc.GetPasteBySlug(ctx, paste.Slug, ""); err == nil {
					wins.Add(1)
				}
			})
		}
		wg.Wait()
		if wins.Load() != 1 {
			t.Errorf("%d readers got the content, want 1", wins.Load())
		}
	})

	t.Run("search is literal", func(t *testing.T) {
		create(model.CreatePasteRequest{Content: "x", Title: marker + " 100% done_now"})
		create(model.CreatePasteRequest{Content: "x", Title: marker + " 100 done now"})
		for search, want := range map[string]int{marker: 2, marker + " 100%": 1, marker + " 100% done_now": 1, marker + "_": 0, `\`: 0} {
			res, err := svc.ListPastes(ctx, search, "", nil, nil, 50, 0)
			if err != nil {
				t.Fatal(err)
			}
			if res.Total != want || len(res.Pastes) != want {
				t.Errorf("search %q: total %d, rows %d, want %d", search, res.Total, len(res.Pastes), want)
			}
		}
	})

	t.Run("queue purges long-expired pastes", func(t *testing.T) {
		old := create(model.CreatePasteRequest{Content: "old", TTL: "1h"})
		recent := create(model.CreatePasteRequest{Content: "recent", TTL: "1h"})
		for slug, age := range map[string]string{old.Slug: "8 days", recent.Slug: "1 day"} {
			if _, err := db.Pool.Exec(ctx, `UPDATE pastes SET expires_at = NOW() - $2::interval WHERE slug = $1`, slug, age); err != nil {
				t.Fatal(err)
			}
		}

		jobs, err := queue.New(ctx, db.Pool, nil, svc, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := jobs.Start(ctx); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = jobs.Stop(context.Background()) }()

		for {
			_, err := repo.GetPasteBySlug(ctx, old.Slug)
			if errors.Is(err, repository.ErrPasteNotFound) {
				break
			}
			if ctx.Err() != nil {
				t.Fatal("the purge job did not delete the expired paste")
			}
			time.Sleep(100 * time.Millisecond)
		}
		if _, err := repo.GetPasteBySlug(ctx, recent.Slug); !errors.Is(err, repository.ErrPasteExpired) {
			t.Errorf("recently expired paste: got %v", err)
		}
	})
}
