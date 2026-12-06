package recovery

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/argon2"
	"golang.org/x/sys/windows/registry"
)

const (
	crockfordAlphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
	RecoveryFilePath  = `C:\ProgramData\Aegis\recovery.json`
	RecoveryRegPath   = `SOFTWARE\Aegis\Recovery`
	MaxFreeAttempts   = 5
)

type Record struct {
	Version        int       `json:"version"`
	Salt           []byte    `json:"salt"`
	Hash           []byte    `json:"hash"`
	FailedAttempts int       `json:"failed_attempts"`
	LockedUntil    time.Time `json:"locked_until,omitempty"`
	CreatedAt      time.Time `json:"created_at"`
}

// GenerateCode produces 160 random bits + 40-bit SHA-256 check encoded as
// XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX (Crockford Base32, 40 chars = 200 bits).
func GenerateCode() (string, error) {
	raw := make([]byte, 25)
	if _, err := io.ReadFull(rand.Reader, raw[:20]); err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw[:20])
	copy(raw[20:25], sum[:5])

	var chars [40]byte
	// Encode 25 bytes (200 bits) into 40 5-bit Base32 chars
	for i := 0; i < 40; i++ {
		bitPos := i * 5
		byteIdx := bitPos / 8
		bitOff := bitPos % 8
		var val uint16
		val = uint16(raw[byteIdx]) << 8
		if byteIdx+1 < len(raw) {
			val |= uint16(raw[byteIdx+1])
		}
		shift := 16 - 5 - bitOff
		idx := (val >> shift) & 0x1F
		chars[i] = crockfordAlphabet[idx]
	}

	var parts [8]string
	for i := 0; i < 8; i++ {
		parts[i] = string(chars[i*5 : (i+1)*5])
	}
	return strings.Join(parts[:], "-"), nil
}

func NormalizeCode(input string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(strings.TrimSpace(input)) {
		if r == '-' || r == ' ' || r == '\t' || r == '\r' || r == '\n' {
			continue
		}
		switch r {
		case 'O':
			r = '0'
		case 'I', 'L':
			r = '1'
		}
		b.WriteRune(r)
	}
	return b.String()
}

// HashCode hashes the normalized emergency code using Argon2id (64 MiB, t=3, p=4) per §9.
func HashCode(code string) (Record, error) {
	norm := NormalizeCode(code)
	if len(norm) != 40 {
		return Record{}, errors.New("invalid emergency code length")
	}
	salt := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return Record{}, err
	}
	hash := argon2.IDKey([]byte(norm), salt, 3, 64*1024, 4, 32)
	return Record{
		Version:   1,
		Salt:      salt,
		Hash:      hash,
		CreatedAt: time.Now().UTC(),
	}, nil
}

func VerifyCode(rec *Record, candidate string, now time.Time) (bool, time.Duration, error) {
	if rec == nil || len(rec.Salt) == 0 || len(rec.Hash) == 0 {
		return false, 0, errors.New("no recovery record found")
	}
	if !rec.LockedUntil.IsZero() && now.Before(rec.LockedUntil) {
		return false, rec.LockedUntil.Sub(now), errors.New("rate limited")
	}

	norm := NormalizeCode(candidate)
	if len(norm) != 40 {
		applyBackoff(rec, now)
		return false, 0, nil
	}
	candHash := argon2.IDKey([]byte(norm), rec.Salt, 3, 64*1024, 4, 32)
	if subtle.ConstantTimeCompare(candHash, rec.Hash) == 1 {
		rec.FailedAttempts = 0
		rec.LockedUntil = time.Time{}
		return true, 0, nil
	}

	applyBackoff(rec, now)
	return false, 0, nil
}

func applyBackoff(rec *Record, now time.Time) {
	rec.FailedAttempts++
	if rec.FailedAttempts > MaxFreeAttempts {
		shift := rec.FailedAttempts - MaxFreeAttempts
		if shift > 10 {
			shift = 10
		}
		wait := time.Second << shift
		rec.LockedUntil = now.Add(wait)
	}
}

func SaveRecord(rec Record, filePath string) error {
	if filePath == "" {
		filePath = RecoveryFilePath
	}
	data, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	_ = os.MkdirAll(filepath.Dir(filePath), 0700)
	errFile := os.WriteFile(filePath, data, 0600)

	var errReg error
	if k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, RecoveryRegPath, registry.SET_VALUE); err == nil {
		errReg = k.SetBinaryValue("Record", data)
		_ = k.Close()
	} else {
		errReg = err
	}

	if errFile != nil && errReg != nil {
		return errFile
	}
	return nil
}

func LoadRecord(filePath string) (Record, error) {
	if filePath == "" {
		filePath = RecoveryFilePath
	}
	if b, err := os.ReadFile(filePath); err == nil {
		var rec Record
		if json.Unmarshal(b, &rec) == nil && len(rec.Hash) == 32 {
			return rec, nil
		}
	}
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, RecoveryRegPath, registry.QUERY_VALUE); err == nil {
		defer k.Close()
		if b, _, err := k.GetBinaryValue("Record"); err == nil {
			var rec Record
			if json.Unmarshal(b, &rec) == nil && len(rec.Hash) == 32 {
				return rec, nil
			}
		}
	}
	return Record{}, errors.New("no valid recovery record in file or registry")
}
