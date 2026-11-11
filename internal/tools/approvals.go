// Copyright (C) 2026 Lance Duvall
// Project: <https://github.com/lanz/nessus-mcp>
// SPDX-License-Identifier: GPL-3.0-or-later

package tools

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"sync"
	"time"
)

// approvalTTL is how long a dry run's confirm_token stays valid.
const approvalTTL = 10 * time.Minute

// maxApprovals caps the outstanding tokens; the oldest go first.
const maxApprovals = 64

// approvals ties a write tool's confirmation to the exact plan the user saw. A plan's
// digest is an HMAC, under a key made when the server starts, of the tool, the scan,
// its checked targets, and the plan's text. A dry run issues a single-use token for
// its digest, which the confirming call must bring back; a prompt carries the digest
// as its request state. Either way, a confirmation counts only for the same plan.
type approvals struct {
	key []byte
	now func() time.Time

	mu     sync.Mutex
	issued map[string]approval // by token
}

type approval struct {
	digest  string
	expires time.Time
}

func newApprovals() *approvals {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		panic(err) // crypto/rand doesn't fail on supported platforms
	}
	return &approvals{key: key, now: time.Now, issued: map[string]approval{}}
}

// digest identifies a plan.
func (a *approvals) digest(tool string, scanID int, targets, plan string) string {
	m := hmac.New(sha256.New, a.key)
	fmt.Fprintf(m, "%s\x00%d\x00%s\x00%s", tool, scanID, targets, plan)
	return hex.EncodeToString(m.Sum(nil))
}

// issue returns a new token for a plan's digest.
func (a *approvals) issue(digest string) string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	token := hex.EncodeToString(b)
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	var oldest string
	for t, ap := range a.issued {
		if !now.Before(ap.expires) {
			delete(a.issued, t)
		} else if oldest == "" || ap.expires.Before(a.issued[oldest].expires) {
			oldest = t
		}
	}
	if len(a.issued) >= maxApprovals && oldest != "" {
		delete(a.issued, oldest)
	}
	a.issued[token] = approval{digest: digest, expires: now.Add(approvalTTL)}
	return token
}

// redeem reports whether token was issued for digest and hasn't expired. A token is
// used up by any attempt, right or wrong.
func (a *approvals) redeem(token, digest string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	ap, ok := a.issued[token]
	if !ok {
		return false
	}
	delete(a.issued, token)
	return a.now().Before(ap.expires) && subtle.ConstantTimeCompare([]byte(ap.digest), []byte(digest)) == 1
}

// sameDigest compares a prompt's echoed request state with a plan's digest.
func sameDigest(state, digest string) bool {
	return subtle.ConstantTimeCompare([]byte(state), []byte(digest)) == 1
}
