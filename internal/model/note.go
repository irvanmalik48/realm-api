package model

import (
	"time"

	"github.com/google/uuid"
)

// Note is a private Markdown note. Version grows with every change of what is written in
// it, so that an editor with an outdated copy cannot overwrite a newer one.
type Note struct {
	CreatedAt time.Time  `json:"created_at"`
	UpdatedAt time.Time  `json:"updated_at"`
	DeletedAt *time.Time `json:"deleted_at,omitempty"`
	Title     string     `json:"title"`
	Content   string     `json:"content"`
	Tags      []string   `json:"tags"`
	Version   int        `json:"version"`
	ID        uuid.UUID  `json:"id"`
	IsPinned  bool       `json:"is_pinned"`
}

// NoteSummary is a note in a list, with only the start of its text.
type NoteSummary struct {
	CreatedAt time.Time  `json:"created_at"`
	UpdatedAt time.Time  `json:"updated_at"`
	DeletedAt *time.Time `json:"deleted_at,omitempty"`
	Title     string     `json:"title"`
	Excerpt   string     `json:"excerpt"`
	Tags      []string   `json:"tags"`
	ID        uuid.UUID  `json:"id"`
	IsPinned  bool       `json:"is_pinned"`
}

// NoteInput holds what to write into a note; fields left out stay as they are.
type NoteInput struct {
	Title    *string   `json:"title,omitempty"`
	Content  *string   `json:"content,omitempty"`
	Tags     *[]string `json:"tags,omitempty"`
	IsPinned *bool     `json:"is_pinned,omitempty"`
	// Version is the one the change is based on. It is required to change the title,
	// the content or the tags of a note.
	Version *int `json:"version,omitempty"`
}

// NoteFilter narrows a list of notes.
type NoteFilter struct {
	Search string
	Tag    string
	Limit  int
	Offset int
	Trash  bool
}

// NotesListResponse is a page of notes.
type NotesListResponse struct {
	Notes []NoteSummary `json:"notes"`
	Total int           `json:"total"`
}

// NoteTag is a tag and how many notes outside the trash carry it.
type NoteTag struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

// NoteImage is a picture uploaded for use in notes. Only its owner can open it.
type NoteImage struct {
	Width  *int      `json:"width,omitempty"`
	Height *int      `json:"height,omitempty"`
	URL    string    `json:"url"`
	Size   int64     `json:"size"`
	ID     uuid.UUID `json:"id"`
}
