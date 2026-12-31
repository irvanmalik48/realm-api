package repository

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/irvanmalik48/realm-api/internal/database"
	"github.com/irvanmalik48/realm-api/internal/model"
	"github.com/jackc/pgx/v5"
)

var (
	ErrNoteNotFound = errors.New("note not found")
	// ErrNoteConflict means the note changed since the version an update is based on.
	ErrNoteConflict = errors.New("this note was changed somewhere else")
	// ErrNoteQuota means the account holds as many notes or image bytes as it may.
	ErrNoteQuota = errors.New("note storage limit reached")
)

// noteExcerptLength is how many characters of a note its summary shows.
const noteExcerptLength = 240

// NoteLimits is what one account may store, its trash included.
type NoteLimits struct {
	Notes      int
	TextBytes  int64
	Images     int
	ImageBytes int64
}

// NoteRepository stores notes. Every method that takes a user only ever touches that
// user's rows, and answers ErrNoteNotFound for anybody else's.
type NoteRepository interface {
	List(ctx context.Context, userID uuid.UUID, filter model.NoteFilter) ([]model.NoteSummary, int, error)
	Tags(ctx context.Context, userID uuid.UUID) ([]model.NoteTag, error)
	Get(ctx context.Context, userID, id uuid.UUID) (*model.Note, error)
	// Create stores a note unless the account would have more notes or text than allowed.
	Create(ctx context.Context, userID uuid.UUID, note *model.Note, limits NoteLimits) (*model.Note, error)
	Update(ctx context.Context, userID, id uuid.UUID, input *model.NoteInput, limits NoteLimits) (*model.Note, error)
	Trash(ctx context.Context, userID, id uuid.UUID) error
	Restore(ctx context.Context, userID, id uuid.UUID) (*model.Note, error)
	// Delete removes a note that is in the trash for good.
	Delete(ctx context.Context, userID, id uuid.UUID) error
	DeleteTrashedBefore(ctx context.Context, cutoff time.Time) (int64, error)

	// AddImage records who owns a stored file, unless their images would exceed the limits.
	AddImage(ctx context.Context, userID, fileID uuid.UUID, size int64, limits NoteLimits) error
	OwnsImage(ctx context.Context, userID, fileID uuid.UUID) (bool, error)
	// MarkUnusedImages notes since when an image has not appeared in any note of its owner.
	MarkUnusedImages(ctx context.Context) error
	// RemovableImages lists images unused since before cutoff and those of deleted accounts.
	RemovableImages(ctx context.Context, cutoff time.Time, limit int) ([]uuid.UUID, error)
}

type noteRepository struct {
	db *database.DB
}

func NewNoteRepository(db *database.DB) NoteRepository {
	return &noteRepository{db: db}
}

const noteColumns = `id, title, content, tags, is_pinned, version, created_at, updated_at, deleted_at`

func scanNote(row pgx.Row) (*model.Note, error) {
	var n model.Note
	err := row.Scan(&n.ID, &n.Title, &n.Content, &n.Tags, &n.IsPinned, &n.Version, &n.CreatedAt, &n.UpdatedAt, &n.DeletedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNoteNotFound
	}
	if err != nil {
		return nil, err
	}
	return &n, nil
}

func (r *noteRepository) List(ctx context.Context, userID uuid.UUID, filter model.NoteFilter) ([]model.NoteSummary, int, error) {
	where := `WHERE user_id = $1 AND (deleted_at IS NOT NULL) = $2`
	args := []any{userID, filter.Trash}
	if filter.Search != "" {
		args = append(args, likePattern(filter.Search))
		where += fmt.Sprintf(` AND (title ILIKE $%[1]d OR content ILIKE $%[1]d)`, len(args))
	}
	if filter.Tag != "" {
		args = append(args, filter.Tag)
		where += fmt.Sprintf(` AND $%d = ANY(tags)`, len(args))
	}

	var total int
	if err := r.db.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM notes `+where, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("failed to count notes: %w", err)
	}

	order := `is_pinned DESC, updated_at DESC, id`
	if filter.Trash {
		order = `deleted_at DESC, id`
	}
	args = append(args, noteExcerptLength, filter.Limit, filter.Offset)
	query := fmt.Sprintf(`
		SELECT id, title, left(content, $%d), tags, is_pinned, created_at, updated_at, deleted_at
		FROM notes %s ORDER BY %s LIMIT $%d OFFSET $%d`, len(args)-2, where, order, len(args)-1, len(args))
	rows, err := r.db.Pool.Query(ctx, query, args...)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to list notes: %w", err)
	}
	defer rows.Close()

	notes := make([]model.NoteSummary, 0, filter.Limit)
	for rows.Next() {
		var n model.NoteSummary
		if err := rows.Scan(&n.ID, &n.Title, &n.Excerpt, &n.Tags, &n.IsPinned, &n.CreatedAt, &n.UpdatedAt, &n.DeletedAt); err != nil {
			return nil, 0, fmt.Errorf("failed to read note: %w", err)
		}
		notes = append(notes, n)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("failed to read notes: %w", err)
	}
	return notes, total, nil
}

func (r *noteRepository) Tags(ctx context.Context, userID uuid.UUID) ([]model.NoteTag, error) {
	rows, err := r.db.Pool.Query(ctx, `
		SELECT tag, COUNT(*) FROM notes, unnest(tags) AS tag
		WHERE user_id = $1 AND deleted_at IS NULL
		GROUP BY tag ORDER BY tag`, userID)
	if err != nil {
		return nil, fmt.Errorf("failed to list note tags: %w", err)
	}
	defer rows.Close()

	tags := []model.NoteTag{}
	for rows.Next() {
		var t model.NoteTag
		if err := rows.Scan(&t.Name, &t.Count); err != nil {
			return nil, fmt.Errorf("failed to read note tag: %w", err)
		}
		tags = append(tags, t)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed to read note tags: %w", err)
	}
	return tags, nil
}

func (r *noteRepository) Get(ctx context.Context, userID, id uuid.UUID) (*model.Note, error) {
	return r.get(ctx, r.db.Pool, userID, id)
}

func (r *noteRepository) get(ctx context.Context, db rowQuerier, userID, id uuid.UUID) (*model.Note, error) {
	note, err := scanNote(db.QueryRow(ctx, `SELECT `+noteColumns+` FROM notes WHERE id = $1 AND user_id = $2`, id, userID))
	if err != nil && !errors.Is(err, ErrNoteNotFound) {
		return nil, fmt.Errorf("failed to read note: %w", err)
	}
	return note, err
}

// withinQuota runs add after check, while no other request of the same user can add
// anything, so that parallel requests cannot pass the limit together.
func (r *noteRepository) withinQuota(ctx context.Context, userID uuid.UUID, check string, args []any, add func(pgx.Tx) error) error {
	tx, err := r.db.Pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("failed to begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, `SELECT 1 FROM users WHERE id = $1 FOR NO KEY UPDATE`, userID); err != nil {
		return fmt.Errorf("failed to lock account: %w", err)
	}
	var allowed bool
	if err := tx.QueryRow(ctx, check, args...).Scan(&allowed); err != nil {
		return fmt.Errorf("failed to check note storage: %w", err)
	}
	if !allowed {
		return ErrNoteQuota
	}
	if err := add(tx); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("failed to commit: %w", err)
	}
	return nil
}

func (r *noteRepository) Create(ctx context.Context, userID uuid.UUID, note *model.Note, limits NoteLimits) (*model.Note, error) {
	var created *model.Note
	err := r.withinQuota(ctx, userID,
		`SELECT COUNT(*) < $2 AND COALESCE(SUM(octet_length(content)), 0) + $3 <= $4 FROM notes WHERE user_id = $1`,
		[]any{userID, limits.Notes, len(note.Content), limits.TextBytes},
		func(tx pgx.Tx) (err error) {
			created, err = scanNote(tx.QueryRow(ctx, `
				INSERT INTO notes (user_id, title, content, tags, is_pinned)
				VALUES ($1, $2, $3, $4, $5) RETURNING `+noteColumns,
				userID, note.Title, note.Content, note.Tags, note.IsPinned))
			if err != nil {
				return fmt.Errorf("failed to insert note: %w", err)
			}
			return nil
		})
	if err != nil {
		return nil, err
	}
	return created, nil
}

func (r *noteRepository) Update(ctx context.Context, userID, id uuid.UUID, input *model.NoteInput, limits NoteLimits) (*model.Note, error) {
	if input.Content == nil {
		return r.update(ctx, r.db.Pool, userID, id, input)
	}
	var updated *model.Note
	// A note may always get shorter, also in an account that is over the limit
	err := r.withinQuota(ctx, userID, `
		SELECT COALESCE(SUM(octet_length(content)) FILTER (WHERE id <> $2), 0) + $3 <= $4
			OR $3 <= COALESCE(MAX(octet_length(content)) FILTER (WHERE id = $2), 0)
		FROM notes WHERE user_id = $1`, []any{userID, id, len(*input.Content), limits.TextBytes},
		func(tx pgx.Tx) (err error) {
			updated, err = r.update(ctx, tx, userID, id, input)
			return err
		})
	if err != nil {
		return nil, err
	}
	return updated, nil
}

type rowQuerier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

func (r *noteRepository) update(ctx context.Context, db rowQuerier, userID, id uuid.UUID, input *model.NoteInput) (*model.Note, error) {
	// Pinning alone does not change what is written, so it needs no version and leaves
	// the date alone
	edits := input.Title != nil || input.Content != nil || input.Tags != nil
	note, err := scanNote(db.QueryRow(ctx, `
		UPDATE notes SET
			title = COALESCE($3, title),
			content = COALESCE($4, content),
			tags = COALESCE($5, tags),
			is_pinned = COALESCE($6, is_pinned),
			version = version + CASE WHEN $7 THEN 1 ELSE 0 END,
			updated_at = CASE WHEN $7 THEN NOW() ELSE updated_at END
		WHERE id = $1 AND user_id = $2 AND deleted_at IS NULL AND (NOT $7 OR version = $8)
		RETURNING `+noteColumns,
		id, userID, input.Title, input.Content, input.Tags, input.IsPinned, edits, input.Version))
	if err == nil {
		return note, nil
	}
	if !errors.Is(err, ErrNoteNotFound) {
		return nil, fmt.Errorf("failed to update note: %w", err)
	}
	current, err := r.get(ctx, db, userID, id)
	if err != nil {
		return nil, err
	}
	if current.DeletedAt != nil {
		return nil, ErrNoteNotFound
	}
	return nil, ErrNoteConflict
}

// change runs a statement that must hit exactly one note.
func (r *noteRepository) change(ctx context.Context, op, query string, args ...any) error {
	tag, err := r.db.Pool.Exec(ctx, query, args...)
	if err != nil {
		return fmt.Errorf("failed to %s note: %w", op, err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNoteNotFound
	}
	return nil
}

func (r *noteRepository) Trash(ctx context.Context, userID, id uuid.UUID) error {
	return r.change(ctx, "trash", `
		UPDATE notes SET deleted_at = NOW() WHERE id = $1 AND user_id = $2 AND deleted_at IS NULL`, id, userID)
}

func (r *noteRepository) Restore(ctx context.Context, userID, id uuid.UUID) (*model.Note, error) {
	note, err := scanNote(r.db.Pool.QueryRow(ctx, `
		UPDATE notes SET deleted_at = NULL
		WHERE id = $1 AND user_id = $2 AND deleted_at IS NOT NULL RETURNING `+noteColumns, id, userID))
	if err != nil && !errors.Is(err, ErrNoteNotFound) {
		return nil, fmt.Errorf("failed to restore note: %w", err)
	}
	return note, err
}

func (r *noteRepository) Delete(ctx context.Context, userID, id uuid.UUID) error {
	return r.change(ctx, "delete", `
		DELETE FROM notes WHERE id = $1 AND user_id = $2 AND deleted_at IS NOT NULL`, id, userID)
}

func (r *noteRepository) DeleteTrashedBefore(ctx context.Context, cutoff time.Time) (int64, error) {
	tag, err := r.db.Pool.Exec(ctx, `DELETE FROM notes WHERE deleted_at < $1`, cutoff)
	if err != nil {
		return 0, fmt.Errorf("failed to empty the trash: %w", err)
	}
	return tag.RowsAffected(), nil
}

func (r *noteRepository) AddImage(ctx context.Context, userID, fileID uuid.UUID, size int64, limits NoteLimits) error {
	return r.withinQuota(ctx, userID, `
		SELECT COUNT(*) < $4 AND COALESCE(SUM(f.original_size), 0) + $2 <= $3
		FROM note_images i JOIN files f ON f.id = i.file_id WHERE i.user_id = $1`, []any{userID, size, limits.ImageBytes, limits.Images},
		func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `INSERT INTO note_images (file_id, user_id) VALUES ($1, $2)`, fileID, userID); err != nil {
				return fmt.Errorf("failed to insert note image: %w", err)
			}
			return nil
		})
}

func (r *noteRepository) OwnsImage(ctx context.Context, userID, fileID uuid.UUID) (bool, error) {
	var owns bool
	err := r.db.Pool.QueryRow(ctx, `
		SELECT EXISTS (SELECT 1 FROM note_images WHERE file_id = $1 AND user_id = $2)`, fileID, userID).Scan(&owns)
	if err != nil {
		return false, fmt.Errorf("failed to look up note image: %w", err)
	}
	return owns, nil
}

func (r *noteRepository) MarkUnusedImages(ctx context.Context) error {
	// Reads every note once, however many images there are
	_, err := r.db.Pool.Exec(ctx, `
		WITH shown AS (
			SELECT DISTINCT n.user_id, lower(match[1])::uuid AS file_id
			FROM notes n, regexp_matches(n.content, '/images/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})', 'gi') AS match
			WHERE n.user_id IN (SELECT user_id FROM note_images)
		), usage AS (
			SELECT i.file_id, s.file_id IS NOT NULL AS used
			FROM note_images i LEFT JOIN shown s ON s.user_id = i.user_id AND s.file_id = i.file_id
		)
		UPDATE note_images i
		SET unused_since = CASE WHEN u.used THEN NULL ELSE NOW() END
		FROM usage u
		WHERE u.file_id = i.file_id AND u.used = (i.unused_since IS NOT NULL)`)
	if err != nil {
		return fmt.Errorf("failed to mark unused note images: %w", err)
	}
	return nil
}

func (r *noteRepository) RemovableImages(ctx context.Context, cutoff time.Time, limit int) ([]uuid.UUID, error) {
	// Without a user, the account was deleted
	rows, err := r.db.Pool.Query(ctx, `
		SELECT file_id FROM note_images
		WHERE user_id IS NULL OR unused_since < $1
		ORDER BY unused_since LIMIT $2`, cutoff, limit)
	if err != nil {
		return nil, fmt.Errorf("failed to list removable note images: %w", err)
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return nil, fmt.Errorf("failed to read removable note images: %w", err)
	}
	return ids, nil
}
