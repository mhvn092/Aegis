package odysseus

import (
	"crypto/rand"
	"fmt"
	"math/big"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Unambiguous alphabet (no 0/O/1/l/I) per §10.
const challengeAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789!@#$%&*+-=?"

const (
	SegmentLen         = 100
	MinKeystrokeDelta  = 18 * time.Millisecond
)

func GenerateSegment(length int) (string, error) {
	if length <= 0 {
		length = SegmentLen
	}
	out := make([]byte, length)
	max := big.NewInt(int64(len(challengeAlphabet)))
	for i := 0; i < length; i++ {
		n, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", err
		}
		out[i] = challengeAlphabet[n.Int64()]
	}
	return string(out), nil
}

// SegmentEvaluator validates keystrokes one rune at a time with anti-paste cadence detection (§10).
type SegmentEvaluator struct {
	Target   string
	Pos      int
	LastTime time.Time
}

type KeyOutcome uint8

const (
	KeyAccepted KeyOutcome = iota
	KeySegmentComplete
	KeyTypoReset
	KeyPasteReset
)

func (e *SegmentEvaluator) Feed(ch rune, at time.Time) KeyOutcome {
	if !e.LastTime.IsZero() && at.Sub(e.LastTime) < MinKeystrokeDelta {
		e.Pos = 0
		e.LastTime = time.Time{}
		return KeyPasteReset
	}
	e.LastTime = at
	if e.Pos >= len(e.Target) {
		return KeySegmentComplete
	}
	if byte(ch) != e.Target[e.Pos] {
		e.Pos = 0
		e.LastTime = time.Time{}
		return KeyTypoReset
	}
	e.Pos++
	if e.Pos >= len(e.Target) {
		return KeySegmentComplete
	}
	return KeyAccepted
}

// Windows Console KEY_EVENT_RECORD via ReadConsoleInputW
var (
	procReadConsoleInputW = kernel32.NewProc("ReadConsoleInputW")
	procGetConsoleMode    = kernel32.NewProc("GetConsoleMode")
	procSetConsoleMode    = kernel32.NewProc("SetConsoleMode")
)

type inputRecord struct {
	EventType uint16
	_         uint16
	Event     [16]byte
}

type keyEventRecord struct {
	KeyDown         int32
	RepeatCount     uint16
	VirtualKeyCode  uint16
	VirtualScanCode uint16
	UnicodeChar     uint16
	ControlKeyState uint32
}

// RunChallenge runs an interactive console challenge of `segments` x 100 chars (5 segments = 500 chars).
func RunChallenge(segments int) error {
	if segments <= 0 {
		segments = 5
	}
	return RunChallengeChars(segments * SegmentLen)
}

// RunChallengeChars runs a challenge of totalChars split into <=100-char segments.
func RunChallengeChars(totalChars int) error {
	if totalChars <= 0 {
		totalChars = 500
	}
	var segLens []int
	for rem := totalChars; rem > 0; {
		n := SegmentLen
		if rem < n {
			n = rem
		}
		segLens = append(segLens, n)
		rem -= n
	}

	hIn := windows.Handle(windows.Stdin)
	var origMode uint32
	r1, _, _ := procGetConsoleMode.Call(uintptr(hIn), uintptr(unsafe.Pointer(&origMode)))
	if r1 != 0 {
		// Disable line input, echo input, window buffer size events, and mouse input (§10)
		newMode := origMode &^ (0x0002 | 0x0004 | 0x0008 | 0x0010)
		_, _, _ = procSetConsoleMode.Call(uintptr(hIn), uintptr(newMode))
		defer procSetConsoleMode.Call(uintptr(hIn), uintptr(origMode))
	}

	fmt.Printf("\n=== AEGIS Anti-Impulse Challenge (%d chars across %d segments) ===\n", totalChars, len(segLens))
	fmt.Println("Type each segment character-by-character. Paste or fast bursts regenerate the segment; typos reset only the current segment. Press Esc or Ctrl+C to abort.")

	for idx, segLen := range segLens {
		seg := idx + 1
		for {
			target, err := GenerateSegment(segLen)
			if err != nil {
				return err
			}
			if ok, err := runSingleSegment(hIn, seg, len(segLens), target); err != nil {
				return err
			} else if ok {
				break
			}
		}
	}
	return nil
}

// RunPresetChallenge enforces raw character-by-character anti-paste typing on a server-issued prompt.
func RunPresetChallenge(prompt string) error {
	if prompt == "" {
		return fmt.Errorf("empty challenge prompt")
	}
	var segs []string
	for off := 0; off < len(prompt); off += SegmentLen {
		end := off + SegmentLen
		if end > len(prompt) {
			end = len(prompt)
		}
		segs = append(segs, prompt[off:end])
	}

	hIn := windows.Handle(windows.Stdin)
	var origMode uint32
	r1, _, _ := procGetConsoleMode.Call(uintptr(hIn), uintptr(unsafe.Pointer(&origMode)))
	if r1 != 0 {
		newMode := origMode &^ (0x0002 | 0x0004 | 0x0008 | 0x0010)
		_, _, _ = procSetConsoleMode.Call(uintptr(hIn), uintptr(newMode))
		defer procSetConsoleMode.Call(uintptr(hIn), uintptr(origMode))
	}

	fmt.Printf("\n=== AEGIS Server-Verified Anti-Impulse Challenge (%d chars across %d segments) ===\n", len(prompt), len(segs))
	fmt.Println("Type each segment character-by-character. Paste/bursts or typos reset the current segment. Press Esc or Ctrl+C to abort.")

	for idx, target := range segs {
		for {
			ok, err := runSingleSegment(hIn, idx+1, len(segs), target)
			if err != nil {
				return err
			}
			if ok {
				break
			}
		}
	}
	return nil
}

func runSingleSegment(hIn windows.Handle, seg, totalSegs int, target string) (bool, error) {
	eval := &SegmentEvaluator{Target: target}
	fmt.Printf("\n[Segment %d/%d (%d chars)]\n%s\n> ", seg, totalSegs, len(target), target)
	for {
		ch, repeat, err := readConsoleChar(hIn)
		if err != nil {
			return false, err
		}
		if ch == 3 || ch == 27 { // Ctrl+C or Esc
			fmt.Println("\nChallenge aborted.")
			return false, fmt.Errorf("challenge aborted by user")
		}
		if repeat > 1 {
			fmt.Println("\n[!] Multi-char burst/paste detected — restarting segment.")
			return false, nil
		}
		switch eval.Feed(ch, time.Now()) {
		case KeyAccepted:
			fmt.Print(string(ch))
		case KeySegmentComplete:
			fmt.Print(string(ch))
			fmt.Printf("\n[OK] Segment %d/%d complete.\n", seg, totalSegs)
			return true, nil
		case KeyTypoReset:
			fmt.Println("\n[!] Typo — restarting segment.")
			return false, nil
		case KeyPasteReset:
			fmt.Println("\n[!] Burst/paste (<18ms) detected — restarting segment.")
			return false, nil
		}
	}
}

func readConsoleChar(hIn windows.Handle) (rune, uint16, error) {
	var recs [8]inputRecord
	for {
		var read uint32
		r1, _, err := procReadConsoleInputW.Call(
			uintptr(hIn),
			uintptr(unsafe.Pointer(&recs[0])),
			uintptr(len(recs)),
			uintptr(unsafe.Pointer(&read)),
		)
		if r1 == 0 {
			return 0, 0, err
		}
		if read == 0 {
			continue
		}
		n := int(read)
		if n > len(recs) {
			n = len(recs)
		}
		if ch, repeat, ok := parseConsoleBatch(recs[:n]); ok {
			return ch, repeat, nil
		}
	}
}

func parseConsoleBatch(recs []inputRecord) (ch rune, repeat uint16, hasChar bool) {
	printableCount := 0
	var firstChar rune

	for i := range recs {
		rec := recs[i]
		if rec.EventType != 0x0001 { // KEY_EVENT
			continue
		}
		ke := (*keyEventRecord)(unsafe.Pointer(&rec.Event[0]))
		if ke.KeyDown == 0 || ke.UnicodeChar == 0 {
			continue
		}
		r := utf16.Decode([]uint16{ke.UnicodeChar})[0]
		if r == 3 || r == 27 { // Ctrl+C or Esc
			return r, 1, true
		}
		// Skip Enter, Tab, Backspace, and other control characters (< 32)
		if r < 32 {
			continue
		}
		cnt := int(ke.RepeatCount)
		if cnt < 1 {
			cnt = 1
		}
		if printableCount == 0 {
			firstChar = r
		}
		printableCount += cnt
	}

	if printableCount == 0 {
		return 0, 0, false
	}
	if printableCount == 1 {
		return firstChar, 1, true
	}
	return 0, uint16(printableCount), true
}
