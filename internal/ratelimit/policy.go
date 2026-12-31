package ratelimit

import (
	"time"

	"github.com/irvanmalik48/realm-api/internal/clientip"
)

// Policy is a named Rule and what it is counted by.
type Policy struct {
	Name string
	Rule Rule
	// Shared replaces Rule, when set, for callers without a verified visitor: many people can
	// be behind such an address, like all the visitors of an app that does not name them.
	Shared Rule
	// PerAccount counts signed-in callers by account; anonymous ones still count by client.
	PerAccount bool
}

// The limits that apply before a request is handled. Limits that depend on what is in the
// request, such as password attempts per account, are taken by the code that checks it.
var (
	// Overall applies to every request on top of the more specific limits.
	Overall = Policy{Name: "overall", Rule: Rule{Burst: 1200, Per: time.Minute}}

	// Refused is how many gRPC calls over Overall are still told when to try again. Calls past
	// that are refused before their message is read, where only the status can be sent.
	Refused = Policy{Name: "refused", Rule: Rule{Burst: 300, Per: time.Minute}}

	// Public replaces Overall for files and health checks. The blog serves those to all its
	// visitors from a few addresses of its host, and cannot name the visitor.
	Public = Policy{Name: "public", Rule: Rule{Burst: 6000, Per: time.Minute}}

	Auth         = Policy{Name: "auth", Rule: Rule{Burst: 20, Per: time.Minute}}
	Register     = Policy{Name: "register", Rule: Rule{Burst: 30, Per: time.Hour}}
	Availability = Policy{Name: "availability", Rule: Rule{Burst: 30, Per: time.Minute}}
	OAuthStart   = Policy{Name: "oauth-start", Rule: Rule{Burst: 30, Per: time.Minute}}
	// AccountChange covers password, 2FA, sign-in methods and account deletion.
	AccountChange = Policy{Name: "account-change", Rule: Rule{Burst: 20, Per: 10 * time.Minute}, PerAccount: true}
	Profile       = Policy{Name: "profile", Rule: Rule{Burst: 30, Per: time.Minute}, PerAccount: true}
	Avatar        = Policy{Name: "avatar", Rule: Rule{Burst: 10, Per: 10 * time.Minute}, PerAccount: true}

	// Browser covers the sign-in pages people open; each /oauth2/authorize stores a row.
	Browser = Policy{Name: "oidc-browser", Rule: Rule{Burst: 60, Per: time.Minute}}
	// Backchannel covers the token endpoints that app servers call for all their users.
	Backchannel = Policy{Name: "oidc-backchannel", Rule: Rule{Burst: 600, Per: time.Minute}}

	Comment     = Policy{Name: "comment", Rule: Rule{Burst: 10, Per: time.Minute}, PerAccount: true}
	Reaction    = Policy{Name: "reaction", Rule: Rule{Burst: 60, Per: time.Minute}, PerAccount: true}
	PasteCreate = Policy{Name: "paste-create", Rule: Rule{Burst: 20, Per: time.Minute}, Shared: Rule{Burst: 60, Per: time.Minute}}
	// PasteTotal has no daily rule for shared addresses, where one visitor could use up the day
	// for all the others. It refills by ten pastes a minute instead.
	PasteTotal = Policy{Name: "paste-total", Rule: Rule{Burst: 500, Per: 24 * time.Hour}, Shared: Rule{Burst: 600, Per: time.Hour}}
	// PasteBytes bounds how much one address can store, whatever the size of each paste.
	PasteBytes    = Policy{Name: "paste-bytes", Rule: Rule{Burst: 100 << 20, Per: 24 * time.Hour}, Shared: Rule{Burst: 30 << 20, Per: time.Hour}}
	Contact       = Policy{Name: "contact", Rule: Rule{Burst: 5, Per: 10 * time.Minute}}
	Event         = Policy{Name: "event", Rule: Rule{Burst: 300, Per: time.Minute}}
	ImageMetadata = Policy{Name: "image-metadata", Rule: Rule{Burst: 120, Per: time.Minute}}
	LastFM        = Policy{Name: "lastfm", Rule: Rule{Burst: 300, Per: time.Minute}}
	// NoteWrite leaves room for an editor that saves while its user types.
	NoteWrite = Policy{Name: "note-write", Rule: Rule{Burst: 120, Per: time.Minute}, PerAccount: true}
	// NoteRead includes the images in notes.
	NoteRead = Policy{Name: "note-read", Rule: Rule{Burst: 600, Per: time.Minute}, PerAccount: true}
	// NoteSearch covers searches, each of which reads all text of the account.
	NoteSearch = Policy{Name: "note-search", Rule: Rule{Burst: 120, Per: time.Minute}, PerAccount: true}
	// Listing covers reads that search or count whole tables.
	Listing    = Policy{Name: "listing", Rule: Rule{Burst: 240, Per: time.Minute}}
	Upload     = Policy{Name: "upload", Rule: Rule{Burst: 60, Per: time.Minute}, PerAccount: true}
	AdminWrite = Policy{Name: "admin-write", Rule: Rule{Burst: 120, Per: time.Minute}, PerAccount: true}
	AdminRead  = Policy{Name: "admin-read", Rule: Rule{Burst: 300, Per: time.Minute}, PerAccount: true}
	Stream     = Policy{Name: "stream", Rule: Rule{Burst: 30, Per: time.Minute}, PerAccount: true}
)

// Limits on guessing a secret.
var (
	// Successful attempts are refunded, so these count failures.

	// PasswordPerClient is one client trying one account.
	PasswordPerClient = Rule{Burst: 10, Per: time.Minute}
	// PasswordPerAccount is everyone trying one account. One client cannot use it up, and it
	// refills all the time, so the owner is not locked out by somebody else's guesses.
	PasswordPerAccount = Rule{Burst: 60, Per: time.Minute}

	// SecondFactor limits count codes for an account whose password was already right.
	SecondFactorPerClient  = Rule{Burst: 5, Per: time.Minute}
	SecondFactorHourly     = Rule{Burst: 30, Per: time.Hour}
	SecondFactorPerAccount = Rule{Burst: 120, Per: time.Hour}

	// Reauth counts password checks by an account that is already signed in.
	Reauth       = Rule{Burst: 5, Per: time.Minute}
	ReauthHourly = Rule{Burst: 30, Per: time.Hour}

	// PastePerClient is one client trying one protected paste. There is no limit for the
	// paste as a whole, because anyone could use it up to keep the others out.
	PastePerClient = Rule{Burst: 10, Per: time.Minute}
	// PasteShared is the same for an address that many people may be behind.
	PasteShared = Rule{Burst: 30, Per: time.Minute}

	// ContactRelay bounds a server that forwards contact messages but is not a known app.
	ContactRelay = Rule{Burst: 30, Per: 10 * time.Minute}

	// LoginRequest counts attempts within one sign-in request, successful or not.
	LoginRequest = Rule{Burst: 10, Per: time.Minute}
)

// appShare is how much more a realm app may do than one visitor when it has not said
// which visitor a call is for. It keeps such an app working for all of them.
const appShare = 20

// Check takes one event of each policy and reports the first one that is used up.
func (l *Limiter) Check(client clientip.Client, account string, policies ...Policy) (wait time.Duration, ok bool) {
	return l.check(client, account, 1, policies...)
}

// CheckAmount is Check for policies that count something other than events, such as bytes.
func (l *Limiter) CheckAmount(client clientip.Client, amount int, policy Policy) (wait time.Duration, ok bool) {
	return l.check(client, "", amount, policy)
}

// SetShared changes a policy's Shared rule. Call it before the limiter is in use.
func (l *Limiter) SetShared(policy Policy, burst int) {
	if burst <= 0 {
		return
	}
	if l.shared == nil {
		l.shared = make(map[string]Rule)
	}
	l.shared[policy.Name] = Rule{Burst: burst, Per: policy.Shared.Per}
}

func (l *Limiter) sharedRule(p *Policy) (Rule, bool) {
	if l != nil {
		if rule, ok := l.shared[p.Name]; ok {
			return rule, true
		}
	}
	return p.Shared, p.Shared.Burst > 0
}

func (l *Limiter) check(client clientip.Client, account string, amount int, policies ...Policy) (wait time.Duration, ok bool) {
	for i := range policies {
		p := &policies[i]
		key, rule := client.Key(), p.Rule
		switch {
		case p.PerAccount && account != "":
			key = "account:" + account
		case !client.Vouched:
			if shared, set := l.sharedRule(p); set {
				rule = shared
			} else if client.App != "" {
				rule.Burst *= appShare
			}
		}
		if wait, ok = l.take(p.Name+"|"+key, rule, amount); !ok {
			return wait, false
		}
	}
	return 0, true
}

// Attempt is one counter for a guess at a secret.
type Attempt struct {
	Key  string
	Rule Rule
}

// Guess takes one event from every counter. It returns an *Exceeded for reason, and leaves
// the other counters as they were, when one of them is used up.
func (l *Limiter) Guess(reason error, attempts ...Attempt) error {
	for i, a := range attempts {
		if wait, ok := l.Take(a.Key, a.Rule); !ok {
			l.Correct(attempts[:i]...)
			return &Exceeded{Reason: reason, Wait: wait}
		}
	}
	return nil
}

// Correct refunds a guess that was right.
func (l *Limiter) Correct(attempts ...Attempt) {
	for _, a := range attempts {
		l.Refund(a.Key, a.Rule)
	}
}
