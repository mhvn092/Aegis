package classify

import (
	"net"
	"strings"
	"sync"

	"aegis/internal/lists"
	"golang.org/x/net/idna"
)

// SuffixTrie stores domain names reversed by DNS label for O(labels) suffix matching.
type SuffixTrie struct {
	root *trieNode
}

type trieNode struct {
	children map[string]*trieNode
	terminal bool
}

func NewSuffixTrie(domains ...string) *SuffixTrie {
	t := &SuffixTrie{
		root: &trieNode{children: make(map[string]*trieNode)},
	}
	for _, d := range domains {
		t.Insert(d)
	}
	return t
}

func (t *SuffixTrie) Insert(domain string) {
	norm, ok := NormalizeDomain(domain)
	if !ok {
		return
	}
	labels := strings.Split(norm, ".")
	node := t.root
	for i := len(labels) - 1; i >= 0; i-- {
		lbl := labels[i]
		if lbl == "" {
			continue
		}
		if node.children == nil {
			node.children = make(map[string]*trieNode)
		}
		child, exists := node.children[lbl]
		if !exists {
			child = &trieNode{}
			node.children[lbl] = child
		}
		node = child
	}
	node.terminal = true
}

// Match returns true if domain equals or is a subdomain of any domain in the trie.
func (t *SuffixTrie) Match(normDomain string) bool {
	if t == nil || normDomain == "" {
		return false
	}
	node := t.root
	end := len(normDomain)
	for end > 0 {
		dot := strings.LastIndexByte(normDomain[:end], '.')
		var lbl string
		if dot < 0 {
			lbl = normDomain[:end]
			end = 0
		} else {
			lbl = normDomain[dot+1 : end]
			end = dot
		}
		if node.children == nil {
			return false
		}
		child, exists := node.children[lbl]
		if !exists {
			return false
		}
		if child.terminal {
			return true
		}
		node = child
	}
	return false
}

// NormalizeDomain converts input to lowercase ASCII A-labels (Punycode xn--),
// strips trailing dot and :port, and validates DNS hostname constraints (§4.1).
func NormalizeDomain(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false
	}

	// Handle IPv6 bracketed form or strip :port safely.
	if strings.HasPrefix(s, "[") {
		if h, _, err := net.SplitHostPort(s); err == nil {
			s = h
		} else {
			s = strings.Trim(s, "[]")
		}
	} else if strings.Count(s, ":") == 1 {
		if h, _, err := net.SplitHostPort(s); err == nil {
			s = h
		}
	}

	s = strings.TrimSuffix(s, ".")
	s = strings.ToLower(s)
	if s == "" || len(s) > 253 {
		return "", false
	}

	// Reject control chars, whitespace, path separators, or query tricks.
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= 0x20 || c == '/' || c == '\\' || c == '?' || c == '#' || c == '@' {
			return "", false
		}
	}

	// If it's a literal IP address, normalize it; caller handles IP semantics.
	if ip := net.ParseIP(s); ip != nil {
		return ip.String(), true
	}

	// Convert to ASCII A-labels (Punycode) per §4.1; never decode to Unicode.
	ascii, err := idna.Lookup.ToASCII(s)
	if err != nil {
		return "", false
	}
	ascii = strings.ToLower(strings.TrimSuffix(ascii, "."))
	if ascii == "" || len(ascii) > 253 {
		return "", false
	}

	// Validate labels.
	labels := strings.Split(ascii, ".")
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 {
			return "", false
		}
	}
	return ascii, true
}

// SuffixSet is a compact flat hash-set supporting O(labels) domain suffix matching
// for large embedded blocklists (~500k domains) with minimal memory overhead.
type SuffixSet struct {
	domains map[string]struct{}
}

func NewSuffixSet(domains ...string) *SuffixSet {
	s := &SuffixSet{
		domains: make(map[string]struct{}, len(domains)),
	}
	for _, d := range domains {
		if d != "" {
			s.domains[d] = struct{}{}
		}
	}
	return s
}

func (s *SuffixSet) Match(normDomain string) bool {
	if s == nil || len(s.domains) == 0 || normDomain == "" {
		return false
	}
	cur := normDomain
	for cur != "" {
		if _, ok := s.domains[cur]; ok {
			return true
		}
		dot := strings.IndexByte(cur, '.')
		if dot < 0 {
			break
		}
		cur = cur[dot+1:]
	}
	return false
}

var (
	embeddedOnce sync.Once
	embeddedSet  *SuffixSet
)

func getEmbeddedNSFWSet() *SuffixSet {
	embeddedOnce.Do(func() {
		embeddedSet = NewSuffixSet(lists.LoadEmbeddedNSFW()...)
	})
	return embeddedSet
}

// Classifier implements the §4.2 deterministic classification pipeline.
type Classifier struct {
	mu           sync.RWMutex
	coreTrie     *SuffixTrie
	embeddedSet  *SuffixSet
	platformTrie *SuffixTrie
	mixedTrie    *SuffixTrie
	userTrie     *SuffixTrie
	allowTrie    *SuffixTrie
	syncTrie     *SuffixTrie
	appeals      map[string]struct{}
	echMap       map[string]struct{}
	adultTLDs    map[string]struct{}
	exclusions   []string
}

func NewClassifier(userDomains, syncDomains, appeals []string) *Classifier {
	c := &Classifier{
		coreTrie:     NewSuffixTrie(lists.CoreAdultDomains...),
		embeddedSet:  getEmbeddedNSFWSet(),
		platformTrie: NewSuffixTrie(lists.PlatformDomains...),
		mixedTrie:    NewSuffixTrie(lists.MixedPlatformSuffixes...),
		userTrie:     NewSuffixTrie(userDomains...),
		allowTrie:    NewSuffixTrie(lists.ProtectedAllowlist...),
		syncTrie:     NewSuffixTrie(syncDomains...),
		appeals:      make(map[string]struct{}),
		echMap:       make(map[string]struct{}),
		adultTLDs:    make(map[string]struct{}),
		exclusions:   lists.HeuristicExclusions,
	}
	for _, ech := range lists.ECHOuterNames {
		if norm, ok := NormalizeDomain(ech); ok {
			c.echMap[norm] = struct{}{}
		}
	}
	for _, tld := range lists.AdultTLDs {
		c.adultTLDs[strings.ToLower(tld)] = struct{}{}
	}
	for _, ap := range appeals {
		if norm, ok := NormalizeDomain(ap); ok {
			c.appeals[norm] = struct{}{}
		}
	}
	return c
}

func (c *Classifier) UpdateDynamic(userDomains, syncDomains, appeals []string) {
	uTrie := NewSuffixTrie(userDomains...)
	sTrie := NewSuffixTrie(syncDomains...)
	apMap := make(map[string]struct{}, len(appeals))
	for _, ap := range appeals {
		if norm, ok := NormalizeDomain(ap); ok {
			apMap[norm] = struct{}{}
		}
	}
	c.mu.Lock()
	c.userTrie = uTrie
	c.syncTrie = sTrie
	c.appeals = apMap
	c.mu.Unlock()
}

func (c *Classifier) AddUserBlock(domain string) bool {
	norm, ok := NormalizeDomain(domain)
	if !ok || c.IsProtectedAllowlisted(norm) {
		return false
	}
	c.mu.Lock()
	c.userTrie.Insert(norm)
	c.mu.Unlock()
	return true
}

func (c *Classifier) IsProtectedAllowlisted(raw string) bool {
	norm, ok := NormalizeDomain(raw)
	if !ok {
		return false
	}
	return c.allowTrie.Match(norm)
}

func (c *Classifier) IsMixedPlatform(raw string) bool {
	norm, ok := NormalizeDomain(raw)
	if !ok {
		return false
	}
	return c.mixedTrie.Match(norm)
}

type Result struct {
	Normalized string
	Verdict    lists.Verdict
	Reason     string
}

// Classify executes the §4.2 decision order.
func (c *Classifier) Classify(raw string) Result {
	norm, ok := NormalizeDomain(raw)
	if !ok {
		return Result{Normalized: raw, Verdict: lists.VerdictBlockMalformed, Reason: "malformed domain"}
	}

	// Literal IPs (e.g. from FakeIP or direct socket without SNI) pass classification;
	// inner TLS SNI will classify the connection.
	if net.ParseIP(norm) != nil {
		return Result{Normalized: norm, Verdict: lists.VerdictAllow, Reason: "ip literal"}
	}

	// ECH outer public names (§3.7).
	if _, isECH := c.echMap[norm]; isECH {
		return Result{Normalized: norm, Verdict: lists.VerdictBlockECH, Reason: "ech outer public name"}
	}

	c.mu.RLock()
	userTrie := c.userTrie
	syncTrie := c.syncTrie
	_, appealed := c.appeals[norm]
	c.mu.RUnlock()

	// Stage 1: Core blocklist (compiled + embedded 497k NSFW dataset) and adjacent-platform list (always win).
	if c.coreTrie.Match(norm) || c.embeddedSet.Match(norm) {
		return Result{Normalized: norm, Verdict: lists.VerdictBlockCore, Reason: "core adult list"}
	}
	if c.platformTrie.Match(norm) || matchesPlatformPrefix(norm) {
		return Result{Normalized: norm, Verdict: lists.VerdictBlockPlatform, Reason: "adjacent platform list"}
	}

	// Stage 2: User blocklist (append-only).
	if userTrie.Match(norm) {
		return Result{Normalized: norm, Verdict: lists.VerdictBlockUser, Reason: "user blocklist"}
	}

	// Stage 3: Adult TLDs.
	tld := rightmostLabel(norm)
	if _, isAdultTLD := c.adultTLDs[tld]; isAdultTLD {
		return Result{Normalized: norm, Verdict: lists.VerdictBlockTLD, Reason: "adult TLD ." + tld}
	}

	// Stage 4: Protected allowlist (skips stages 5 and 6).
	if c.allowTrie.Match(norm) {
		return Result{Normalized: norm, Verdict: lists.VerdictAllowProtected, Reason: "protected allowlist"}
	}

	// Appeal exemption only applies to stages 5 & 6 (§4.5).
	if appealed {
		return Result{Normalized: norm, Verdict: lists.VerdictAllow, Reason: "appealed exception"}
	}

	// Stage 5: Day-zero heuristics.
	if reason, hit := c.matchHeuristic(norm); hit {
		return Result{Normalized: norm, Verdict: lists.VerdictBlockHeuristic, Reason: reason}
	}

	// Stage 6: Synced list.
	if syncTrie.Match(norm) {
		return Result{Normalized: norm, Verdict: lists.VerdictBlockSync, Reason: "synced NSFW list"}
	}

	return Result{Normalized: norm, Verdict: lists.VerdictAllow, Reason: "clean"}
}

func matchesPlatformPrefix(norm string) bool {
	for _, p := range lists.PlatformPrefixPatterns {
		if strings.HasPrefix(norm, p) {
			return true
		}
		if strings.Contains(norm, "."+p) {
			return true
		}
	}
	return false
}

func rightmostLabel(norm string) string {
	dot := strings.LastIndexByte(norm, '.')
	if dot < 0 {
		return norm
	}
	return norm[dot+1:]
}

func (c *Classifier) matchHeuristic(norm string) (string, bool) {
	labels := strings.Split(norm, ".")
	// Do not run heuristics on just the TLD.
	if len(labels) < 2 {
		return "", false
	}

	// Strip excluded safe words before scanning tokens so Scunthorpe-style domains pass.
	cleanedLabels := make([]string, len(labels)-1)
	for i := 0; i < len(labels)-1; i++ {
		lbl := labels[i]
		for _, exc := range c.exclusions {
			lbl = strings.ReplaceAll(lbl, exc, " ")
		}
		cleanedLabels[i] = lbl
	}

	// 1) High-confidence brand roots inside any non-TLD label.
	for _, lbl := range cleanedLabels {
		for _, root := range lists.HighConfidenceRoots {
			if strings.Contains(lbl, root) {
				return "heuristic root: " + root, true
			}
		}
	}

	// 2) Weak token combinator across split tokens: >= 2 distinct weak tokens.
	joined := strings.Join(cleanedLabels, "-")
	parts := strings.FieldsFunc(joined, func(r rune) bool {
		return r == '-' || r == '_' || r == ' ' || (r >= '0' && r <= '9')
	})

	weakHits := make(map[string]struct{})
	for _, part := range parts {
		for _, wt := range lists.WeakTokens {
			if part == wt {
				weakHits[wt] = struct{}{}
			}
		}
	}
	if len(weakHits) >= 2 {
		return "heuristic multi-token match", true
	}

	return "", false
}
