package test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
	"github.com/irvanmalik48/realm-api/internal/auth"
	"github.com/irvanmalik48/realm-api/internal/config"
	"github.com/irvanmalik48/realm-api/internal/database"
	"github.com/irvanmalik48/realm-api/internal/model"
	"github.com/irvanmalik48/realm-api/internal/ratelimit"
	"github.com/irvanmalik48/realm-api/internal/repository"
	"github.com/irvanmalik48/realm-api/internal/router"
	"github.com/irvanmalik48/realm-api/internal/service"
	"github.com/irvanmalik48/realm-api/internal/storage"
)

type noteEnv struct {
	t      *testing.T
	ctx    context.Context
	db     *database.DB
	app    *fiber.App
	paseto auth.PasetoService
	repo   repository.NoteRepository
	files  service.StorageService
	notes  service.NoteService
}

func setupNotes(t *testing.T) *noteEnv {
	t.Helper()
	dsn := os.Getenv("REALM_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("REALM_TEST_DATABASE_URL not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)
	db, err := database.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	paseto, err := auth.NewPasetoService(testPasetoKey)
	if err != nil {
		t.Fatal(err)
	}
	paseto.SetSessionStore(repository.NewUserRepository(db))

	cfg := &config.Config{Environment: "test", MaxUploadSizeMB: 50, StorageDir: t.TempDir()}
	engine, err := storage.NewZstdEngine(cfg.StorageDir)
	if err != nil {
		t.Fatal(err)
	}
	repo := repository.NewNoteRepository(db)
	files := service.NewStorageService(cfg, repository.NewStorageRepository(db), engine)
	return &noteEnv{
		t: t, ctx: ctx, db: db, paseto: paseto, repo: repo, files: files,
		notes: service.NewNoteService(repo, files),
		app:   router.New(cfg, db, &router.ServerDeps{Paseto: paseto, StorageEngine: engine}),
	}
}

func (e *noteEnv) exec(sql string, args ...any) {
	e.t.Helper()
	if _, err := e.db.Pool.Exec(e.ctx, sql, args...); err != nil {
		e.t.Fatal(err)
	}
}

// user creates an ordinary account and signs it in.
func (e *noteEnv) user(name string) (id uuid.UUID, token string) {
	e.t.Helper()
	unique := name + "_" + uuid.NewString()[:8]
	u := &model.User{Email: unique + "@example.test", Username: unique, FullName: name}
	if err := e.db.Pool.QueryRow(e.ctx, `INSERT INTO users (email, username, full_name) VALUES ($1, $2, $3) RETURNING id`,
		u.Email, u.Username, u.FullName).Scan(&u.ID); err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { _, _ = e.db.Pool.Exec(context.Background(), `DELETE FROM users WHERE id = $1`, u.ID) })
	token, session, expires, err := e.paseto.IssueSessionToken(u, time.Hour)
	if err != nil {
		e.t.Fatal(err)
	}
	if err := repository.NewUserRepository(e.db).CreateSession(e.ctx, session, u.ID, expires); err != nil {
		e.t.Fatal(err)
	}
	return u.ID, token
}

func (e *noteEnv) send(req *http.Request) (*http.Response, []byte) {
	e.t.Helper()
	resp, err := e.app.Test(req, 20000)
	if err != nil {
		e.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		e.t.Fatal(err)
	}
	return resp, body
}

// call sends a JSON request, checks the status and decodes the answer into out.
func (e *noteEnv) call(method, path, token string, in any, want int, out any) {
	e.t.Helper()
	resp, body := e.send(bearer(method, path, token, in))
	if resp.StatusCode != want {
		e.t.Fatalf("%s %s: expected %d, got %d %s", method, path, want, resp.StatusCode, body)
	}
	if out != nil {
		if err := json.Unmarshal(body, out); err != nil {
			e.t.Fatalf("%s %s: %v in %s", method, path, err, body)
		}
	}
}

func (e *noteEnv) upload(token string, data []byte) (int, model.NoteImage) {
	e.t.Helper()
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	part, err := form.CreateFormFile("file", "picture.png")
	if err != nil {
		e.t.Fatal(err)
	}
	_, _ = part.Write(data)
	_ = form.Close()
	req := httptest.NewRequest(http.MethodPost, "/v1/notes/images", &body)
	req.Header.Set("Content-Type", form.FormDataContentType())
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, raw := e.send(req)
	var image model.NoteImage
	_ = json.Unmarshal(raw, &image)
	return resp.StatusCode, image
}

func TestNotes_Lifecycle(t *testing.T) {
	e := setupNotes(t)
	_, token := e.user("writer")

	var note model.Note
	e.call(http.MethodPost, "/v1/notes", token, map[string]any{
		"title": "  Physics\nhomework ", "content": "Energy is $E = mc^2$", "tags": []string{"#School", "school", "Two words", ""},
	}, http.StatusCreated, &note)
	if note.Title != "Physics homework" || strings.Join(note.Tags, "|") != "school|two-words" || note.Version != 1 {
		t.Fatalf("unexpected note: %+v", note)
	}
	path := "/v1/notes/" + note.ID.String()

	var updated model.Note
	e.call(http.MethodPatch, path, token, map[string]any{"content": "New text", "version": 1}, http.StatusOK, &updated)
	if updated.Content != "New text" || updated.Title != note.Title || len(updated.Tags) != 2 || updated.Version != 2 {
		t.Fatalf("only the content may change: %+v", updated)
	}

	// An editor with the old copy must not overwrite the newer one
	var conflict struct {
		Code string `json:"code"`
	}
	e.call(http.MethodPatch, path, token, map[string]any{"content": "Stale text", "version": 1}, http.StatusConflict, &conflict)
	if conflict.Code != "note_conflict" {
		t.Errorf("expected a code to react to, got %q", conflict.Code)
	}
	e.call(http.MethodPatch, path, token, map[string]any{"content": "No version"}, http.StatusBadRequest, nil)

	var pinned model.Note
	e.call(http.MethodPatch, path, token, map[string]any{"is_pinned": true}, http.StatusOK, &pinned)
	if !pinned.IsPinned || pinned.Version != 2 || !pinned.UpdatedAt.Equal(updated.UpdatedAt) || pinned.Content != "New text" {
		t.Errorf("pinning must change nothing else: %+v", pinned)
	}
	e.call(http.MethodPatch, path, token, map[string]any{"tags": []string{}, "version": 2}, http.StatusOK, &updated)
	if len(updated.Tags) != 0 {
		t.Errorf("tags should be gone: %v", updated.Tags)
	}

	// The trash
	e.call(http.MethodDelete, path+"?permanent=true", token, nil, http.StatusNotFound, nil)
	e.call(http.MethodDelete, path, token, nil, http.StatusOK, nil)
	e.call(http.MethodPatch, path, token, map[string]any{"content": "x", "version": 3}, http.StatusNotFound, nil)
	var list model.NotesListResponse
	e.call(http.MethodGet, "/v1/notes", token, nil, http.StatusOK, &list)
	if list.Total != 0 || list.Notes == nil {
		t.Errorf("a deleted note must leave the list: %+v", list)
	}
	e.call(http.MethodGet, "/v1/notes?trash=true", token, nil, http.StatusOK, &list)
	if list.Total != 1 || list.Notes[0].DeletedAt == nil {
		t.Errorf("a deleted note must be in the trash: %+v", list)
	}
	e.call(http.MethodPost, path+"/restore", token, nil, http.StatusOK, &updated)
	if updated.DeletedAt != nil || updated.Content != "New text" {
		t.Errorf("unexpected restored note: %+v", updated)
	}
	e.call(http.MethodDelete, path, token, nil, http.StatusOK, nil)
	e.call(http.MethodDelete, path+"?permanent=true", token, nil, http.StatusOK, nil)
	e.call(http.MethodGet, path, token, nil, http.StatusNotFound, nil)
}

func TestNotes_ListSearchAndTags(t *testing.T) {
	e := setupNotes(t)
	_, token := e.user("lister")
	add := func(title, content string, pinned bool, tags ...string) {
		e.call(http.MethodPost, "/v1/notes", token, map[string]any{"title": title, "content": content, "is_pinned": pinned, "tags": tags}, http.StatusCreated, nil)
	}
	add("Oldest", "100% done_now "+strings.Repeat("ü", 400), true, "work")
	add("Middle", "plain", false, "work", "home")
	add("Newest", "100 done now", false)

	for query, want := range map[string]string{
		"":                  "Oldest Newest Middle", // pinned first, then the latest
		"?tag=work":         "Oldest Middle",
		"?tag=nothing":      "",
		"?q=100%25":         "Oldest", // wildcards are plain characters
		"?q=done_now":       "Oldest",
		"?q=MIDDLE":         "Middle",
		"?limit=1":          "Oldest",
		"?limit=1&offset=1": "Newest",
	} {
		var list model.NotesListResponse
		e.call(http.MethodGet, "/v1/notes"+query, token, nil, http.StatusOK, &list)
		titles := make([]string, len(list.Notes))
		for i := range list.Notes {
			titles[i] = list.Notes[i].Title
			if len([]rune(list.Notes[i].Excerpt)) > 240 {
				t.Errorf("%q: excerpt too long", query)
			}
		}
		if got := strings.Join(titles, " "); got != want {
			t.Errorf("%q: expected %q, got %q", query, want, got)
		}
		if strings.Contains(query, "limit") && list.Total != 3 {
			t.Errorf("%q: the total must count every page, got %d", query, list.Total)
		}
	}

	var tags struct {
		Tags []model.NoteTag `json:"tags"`
	}
	e.call(http.MethodGet, "/v1/notes/tags", token, nil, http.StatusOK, &tags)
	if len(tags.Tags) != 2 || tags.Tags[0] != (model.NoteTag{Name: "home", Count: 1}) || tags.Tags[1] != (model.NoteTag{Name: "work", Count: 2}) {
		t.Errorf("unexpected tags: %+v", tags.Tags)
	}
}

func TestNotes_InputLimits(t *testing.T) {
	e := setupNotes(t)
	_, token := e.user("limits")
	for name, in := range map[string]map[string]any{
		"long title":    {"title": strings.Repeat("a", 201)},
		"long content":  {"content": strings.Repeat("a", 200_001)},
		"NUL character": {"content": "a\x00b"},
		"NUL in title":  {"title": "a\x00b"},
		"many tags":     {"tags": strings.Split("a b c d e f g h i j k", " ")},
		"long tag":      {"tags": []string{strings.Repeat("a", 41)}},
	} {
		resp, body := e.send(bearer(http.MethodPost, "/v1/notes", token, in))
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: expected 400, got %d %s", name, resp.StatusCode, body)
		}
	}
	// The longest note there can be, in characters that take the most bytes
	e.call(http.MethodPost, "/v1/notes", token, map[string]any{"content": strings.Repeat("😀", 200_000)}, http.StatusCreated, nil)
	e.call(http.MethodGet, "/v1/notes?q=%00", token, nil, http.StatusBadRequest, nil)
}

// TestNotes_ArePrivate covers every route with somebody else's note and image, and nobody.
func TestNotes_ArePrivate(t *testing.T) {
	e := setupNotes(t)
	owner, token := e.user("owner")
	_, stranger := e.user("stranger")
	status, image := e.upload(token, pngOf(t, 8, 6))
	if status != http.StatusCreated || image.Width == nil || *image.Width != 8 || *image.Height != 6 {
		t.Fatalf("upload: %d %+v", status, image)
	}
	var note model.Note
	e.call(http.MethodPost, "/v1/notes", token, map[string]any{"title": "Secret", "tags": []string{"hidden"}}, http.StatusCreated, &note)
	path := "/v1/notes/" + note.ID.String()

	routes := []struct {
		body         any
		method, path string
	}{
		{nil, http.MethodGet, path},
		{map[string]any{"content": "taken over", "version": 1}, http.MethodPatch, path},
		{map[string]any{"is_pinned": true}, http.MethodPatch, path},
		{nil, http.MethodDelete, path},
		{nil, http.MethodDelete, path + "?permanent=true"},
		{nil, http.MethodPost, path + "/restore"},
		{nil, http.MethodGet, image.URL},
	}
	for _, r := range routes {
		e.call(r.method, r.path, stranger, r.body, http.StatusNotFound, nil)
		e.call(r.method, r.path, "", r.body, http.StatusUnauthorized, nil)
	}
	for _, p := range []string{"/v1/notes", "/v1/notes/tags"} {
		e.call(http.MethodGet, p, "", nil, http.StatusUnauthorized, nil)
	}
	var list model.NotesListResponse
	e.call(http.MethodGet, "/v1/notes?q=secret", stranger, nil, http.StatusOK, &list)
	if list.Total != 0 {
		t.Errorf("a stranger found the note: %+v", list)
	}
	if resp, body := e.send(bearer(http.MethodGet, "/v1/notes/tags", stranger, nil)); strings.Contains(string(body), "hidden") {
		t.Errorf("a stranger sees the tag: %d %s", resp.StatusCode, body)
	}

	// The storage routes know nothing about it either, not even for staff
	id := image.ID.String()
	for _, p := range []string{"/v1/storage/" + id, "/v1/storage/" + id + "?format=webp", "/v1/storage/" + id + "/info"} {
		e.call(http.MethodGet, p, token, nil, http.StatusNotFound, nil)
	}
	files, _, err := e.files.List(e.ctx, 100, 0, "", "")
	if err != nil {
		t.Fatal(err)
	}
	for i := range files {
		if files[i].ID == image.ID {
			t.Error("the file list shows a note image")
		}
	}

	resp, data := e.send(bearer(http.MethodGet, image.URL, token, nil))
	if resp.StatusCode != http.StatusOK || !bytes.Equal(data, pngOf(t, 8, 6)) || resp.Header.Get("Content-Type") != "image/png" {
		t.Errorf("the owner must get the image back: %d %s", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	if cache := resp.Header.Get("Cache-Control"); !strings.HasPrefix(cache, "private") {
		t.Errorf("shared caches must not keep the image: %q", cache)
	}
	var untouched model.Note
	e.call(http.MethodGet, path, token, nil, http.StatusOK, &untouched)
	if untouched.Version != 1 || untouched.IsPinned || untouched.Content != "" {
		t.Errorf("a stranger changed the note: %+v", untouched)
	}
	_ = owner
}

func TestNotes_ImageChecks(t *testing.T) {
	e := setupNotes(t)
	_, token := e.user("uploader")
	for name, tc := range map[string]struct {
		data []byte
		want int
	}{
		"not an image": {[]byte("<svg xmlns='http://www.w3.org/2000/svg'><script>alert(1)</script></svg>"), http.StatusBadRequest},
		"truncated":    {pngOf(t, 64, 64)[:40], http.StatusBadRequest},
		"too wide":     {pngOf(t, 5000, 1), http.StatusBadRequest},
		"too large":    {append(pngOf(t, 8, 8), make([]byte, 4<<20)...), http.StatusRequestEntityTooLarge},
	} {
		if status, _ := e.upload(token, tc.data); status != tc.want {
			t.Errorf("%s: expected %d, got %d", name, tc.want, status)
		}
	}
	if status, _ := e.upload("", pngOf(t, 8, 8)); status != http.StatusUnauthorized {
		t.Errorf("signed out: got %d", status)
	}
}

func TestNotes_QuotaHoldsInParallel(t *testing.T) {
	e := setupNotes(t)
	user, _ := e.user("quota")
	const limit = 3
	var wg sync.WaitGroup
	for range 12 {
		wg.Go(func() { _, _ = e.repo.Create(e.ctx, user, &model.Note{Tags: []string{}}, repository.NoteLimits{Notes: limit, TextBytes: 100}) })
	}
	wg.Wait()
	_, total, err := e.repo.List(e.ctx, user, model.NoteFilter{Limit: 100})
	if err != nil || total != limit {
		t.Errorf("expected %d notes, got %d (%v)", limit, total, err)
	}

	file, err := e.files.UploadPrivate(e.ctx, "a.png", bytes.NewReader(pngOf(t, 8, 8)), "image/png")
	if err != nil {
		t.Fatal(err)
	}
	for _, limits := range []repository.NoteLimits{
		{Images: 1, ImageBytes: file.OriginalSize - 1},
		{Images: 0, ImageBytes: file.OriginalSize},
	} {
		if err := e.repo.AddImage(e.ctx, user, file.ID, file.OriginalSize, limits); err != repository.ErrNoteQuota {
			t.Errorf("an image over the limit %+v must be refused, got %v", limits, err)
		}
	}
	if err := e.files.Delete(e.ctx, file.ID); err != nil {
		t.Error(err)
	}
}

func TestNotes_TextLimit(t *testing.T) {
	e := setupNotes(t)
	user, _ := e.user("text")
	limits := repository.NoteLimits{Notes: 10, TextBytes: 10}
	write := func(id uuid.UUID, version int, content string, limits repository.NoteLimits) error {
		_, err := e.repo.Update(e.ctx, user, id, &model.NoteInput{Content: &content, Version: &version}, limits)
		return err
	}

	note, err := e.repo.Create(e.ctx, user, &model.Note{Content: "12345678", Tags: []string{}}, limits)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.repo.Create(e.ctx, user, &model.Note{Content: "123", Tags: []string{}}, limits); err != repository.ErrNoteQuota {
		t.Errorf("a second note over the limit must be refused, got %v", err)
	}
	if err := write(note.ID, 1, "12345678901", limits); err != repository.ErrNoteQuota {
		t.Errorf("growing over the limit must be refused, got %v", err)
	}
	if err := write(note.ID, 1, "1234567890", limits); err != nil {
		t.Errorf("growing up to the limit: %v", err)
	}
	if err := write(note.ID, 2, "123456789", repository.NoteLimits{TextBytes: 5}); err != nil {
		t.Errorf("a note must be able to shrink above the limit: %v", err)
	}
	if err := write(note.ID, 2, "x", limits); err != repository.ErrNoteConflict {
		t.Errorf("an old version must still conflict, got %v", err)
	}
	if err := write(uuid.New(), 1, "x", limits); err != repository.ErrNoteNotFound {
		t.Errorf("an unknown note must stay unknown, got %v", err)
	}
}

// Notes may name what the scan defence answers with a joke, and searches cost more than reads.
func TestNotes_Search(t *testing.T) {
	e := setupNotes(t)
	_, token := e.user("search")
	e.call(http.MethodPost, "/v1/notes", token, map[string]any{"content": "read up on CVE-2026-109618"}, http.StatusCreated, nil)
	var list model.NotesListResponse
	e.call(http.MethodGet, "/v1/notes?q=cve-2026-109618", token, nil, http.StatusOK, &list)
	if list.Total != 1 {
		t.Errorf("found %d notes, expected 1", list.Total)
	}

	status := http.StatusOK
	for range ratelimit.NoteSearch.Rule.Burst + 1 {
		resp, _ := e.send(bearer(http.MethodGet, "/v1/notes?q=x", token, nil))
		status = resp.StatusCode
	}
	if status != http.StatusTooManyRequests {
		t.Errorf("searching without end: got %d", status)
	}
	e.call(http.MethodGet, "/v1/notes", token, nil, http.StatusOK, nil)
}

func TestNotes_Purge(t *testing.T) {
	e := setupNotes(t)
	user, token := e.user("purge")
	leaving, leavingToken := e.user("leaving")

	upload := func(token string) model.NoteImage {
		t.Helper()
		status, image := e.upload(token, pngOf(t, 8, 8))
		if status != http.StatusCreated {
			t.Fatalf("upload: %d", status)
		}
		return image
	}
	shown, trashed, unused, justRemoved := upload(token), upload(token), upload(token), upload(token)
	ofDeleted := upload(leavingToken)
	public, err := e.files.Upload(e.ctx, "public.png", bytes.NewReader(pngOf(t, 8, 8)), "image/png")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = e.files.Delete(context.Background(), public.ID) })
	private, err := e.files.UploadPrivate(e.ctx, "private.png", bytes.NewReader(pngOf(t, 8, 8)), "image/png")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = e.files.Delete(context.Background(), private.ID) })

	write := func(content string) model.Note {
		var note model.Note
		e.call(http.MethodPost, "/v1/notes", token, map[string]any{"content": content}, http.StatusCreated, &note)
		return note
	}
	write("![](/images/" + shown.ID.String() + ")")
	recent := write("![](/images/" + trashed.ID.String() + ")")
	old := write("old")
	for _, n := range []model.Note{recent, old} {
		e.call(http.MethodDelete, "/v1/notes/"+n.ID.String(), token, nil, http.StatusOK, nil)
	}
	e.exec(`UPDATE notes SET deleted_at = NOW() - INTERVAL '31 days' WHERE id = $1`, old.ID)
	e.exec(`UPDATE note_images SET unused_since = NOW() - INTERVAL '8 days' WHERE file_id = ANY($1)`, []uuid.UUID{unused.ID, shown.ID})
	e.exec(`DELETE FROM users WHERE id = $1`, leaving)
	e.exec(`UPDATE files SET created_at = NOW() - INTERVAL '2 hours' WHERE id = ANY($1)`, []uuid.UUID{ofDeleted.ID, public.ID, private.ID})

	if _, _, err := e.notes.Purge(e.ctx); err != nil {
		t.Fatal(err)
	}

	for name, tc := range map[string]struct {
		id   uuid.UUID
		kept bool
	}{
		"in a note":            {shown.ID, true},
		"in a trashed note":    {trashed.ID, true},
		"taken out just now":   {justRemoved.ID, true},
		"public file":          {public.ID, true},
		"other private file":   {private.ID, true},
		"unused for a week":    {unused.ID, false},
		"of a deleted account": {ofDeleted.ID, false},
	} {
		_, stream, err := e.files.Get(e.ctx, tc.id)
		if stream != nil {
			_ = stream.Close()
		}
		if (err == nil) != tc.kept {
			t.Errorf("%s: kept %v, expected %v", name, err == nil, tc.kept)
		}
	}
	if _, err := e.repo.Get(e.ctx, user, old.ID); err != repository.ErrNoteNotFound {
		t.Errorf("a note must leave the trash after 30 days, got %v", err)
	}
	if _, err := e.repo.Get(e.ctx, user, recent.ID); err != nil {
		t.Errorf("a note deleted just now must stay in the trash, got %v", err)
	}
}
