package setup

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode"
)

const (
	// 32 characters without 0, O, 1 and I, so one random byte picks one evenly.
	codeAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	codeLength   = 8
	codeLife     = 10 * time.Minute
	maxClaimSize = 4096
)

// Claim is the content of /etc/serverqalqon/claim.
//
// The code has only 40 bits, so the salted hash alone would not stop a search.
// The code is protected by the file permissions (root and group serverqalqon),
// its 10 minutes of life and the 5 tries that the bot counts.
type Claim struct {
	Salt      string    `json:"salt"`
	Hash      string    `json:"hash"`
	ExpiresAt time.Time `json:"expires_at"`
	Lang      string    `json:"lang"`
}

// ReadClaim reads the claim file. A missing file gives os.ErrNotExist.
func ReadClaim(path string) (*Claim, error) {
	f, err := openRegular(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxClaimSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxClaimSize {
		return nil, errors.New("claim file is too large")
	}
	var claim Claim
	if json.Unmarshal(data, &claim) != nil {
		// The decoder's message may quote the file.
		return nil, errors.New("claim file is not valid")
	}
	return &claim, nil
}

// Matches reports whether typed is the code and it is still valid.
func (c Claim) Matches(typed string, now time.Time) bool {
	// Phones often turn "-" into a longer dash, so every dash is dropped.
	code := strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) || unicode.Is(unicode.Pd, r) {
			return -1
		}
		return unicode.ToUpper(r)
	}, typed)
	same := subtle.ConstantTimeCompare([]byte(hashCode(c.Salt, code)), []byte(c.Hash)) == 1
	return same && now.Before(c.ExpiresAt)
}

func hashCode(salt, code string) string {
	mac := hmac.New(sha256.New, []byte(salt))
	mac.Write([]byte(code))
	return hex.EncodeToString(mac.Sum(nil))
}

func newCode() string {
	b := make([]byte, codeLength)
	rand.Read(b) // never fails since Go 1.24
	for i := range b {
		b[i] = codeAlphabet[int(b[i])%len(codeAlphabet)]
	}
	return string(b)
}

// writeClaim makes a new code and returns it as shown to the user. With an
// owner_id in the settings there is nothing to claim and it returns "".
func (r *runner) writeClaim(ownerID int64) (string, error) {
	if ownerID != 0 {
		return "", nil
	}
	code := newCode()
	claim := Claim{Salt: rand.Text(), ExpiresAt: r.Now().Add(codeLife).UTC(), Lang: r.lang}
	claim.Hash = hashCode(claim.Salt, code)
	data, err := json.Marshal(claim)
	if err != nil {
		return "", fmt.Errorf("encode claim: %w", err)
	}
	if err := r.writeFile("claim", data, r.GroupID, 0o640); err != nil {
		return "", err
	}
	return code[:codeLength/2] + "-" + code[codeLength/2:], nil
}
