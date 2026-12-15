// Package schema implements trie-based URL path clustering, lattice-based JSON
// Schema type inference, and OpenAPI 3.1 contract synthesis from traffic tapes.
package schema

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// SegmentKind classifies an individual URL path segment.
type SegmentKind string

const (
	KindStatic  SegmentKind = "static"
	KindUUID    SegmentKind = "uuid"
	KindInteger SegmentKind = "integer"
	KindULID    SegmentKind = "ulid"
	KindHexID   SegmentKind = "hex"
	KindDate    SegmentKind = "date"
	KindDynamic SegmentKind = "dynamic"
)

var (
	reUUID    = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	reInt     = regexp.MustCompile(`^\d+$`)
	reULID    = regexp.MustCompile(`^[0-9A-HJKMNP-TV-Z]{26}$`)
	reHex     = regexp.MustCompile(`^[0-9a-fA-F]{16,}$`)
	reDate    = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)
	reVersion = regexp.MustCompile(`^(?:v\d+|api)$`)
)

// ClassifySegment inspects a single path segment and detects common ID formats.
func ClassifySegment(seg string) SegmentKind {
	switch {
	case reUUID.MatchString(seg):
		return KindUUID
	case reInt.MatchString(seg):
		return KindInteger
	case reDate.MatchString(seg):
		return KindDate
	case reULID.MatchString(seg):
		return KindULID
	case reHex.MatchString(seg):
		return KindHexID
	default:
		return KindStatic
	}
}

type trieNode struct {
	children map[string]*trieNode
	param    *trieNode
	paramSet map[SegmentKind]struct{}
	terminal bool
}

func newTrieNode() *trieNode {
	return &trieNode{
		children: make(map[string]*trieNode),
		paramSet: make(map[SegmentKind]struct{}),
	}
}

// PathClusterer groups concrete HTTP request paths into parameterized OpenAPI
// path templates using ID-pattern detection and sibling cardinality collapse.
type PathClusterer struct {
	threshold int
	root      *trieNode
}

// NewPathClusterer creates a PathClusterer that collapses static sibling sets
// exceeding cardinalityThreshold (defaults to 3 when <= 0).
func NewPathClusterer(cardinalityThreshold int) *PathClusterer {
	if cardinalityThreshold <= 0 {
		cardinalityThreshold = 3
	}
	return &PathClusterer{
		threshold: cardinalityThreshold,
		root:      newTrieNode(),
	}
}

// Add inserts an observed URL path into the clustering trie.
func (c *PathClusterer) Add(rawPath string) {
	segs := splitURLPath(rawPath)
	cur := c.root
	parentSeg := ""
	for _, seg := range segs {
		kind := ClassifySegment(seg)
		if kind != KindStatic {
			cur = c.ensureParamChild(cur, kind)
			parentSeg = seg
			continue
		}
		if cur.param != nil {
			if child, ok := cur.children[seg]; ok {
				cur = child
				parentSeg = seg
				continue
			}
		}
		child, ok := cur.children[seg]
		if !ok {
			child = newTrieNode()
			cur.children[seg] = child
		}
		cur = child
		parentSeg = seg
	}
	cur.terminal = true
	c.collapseEligible(c.root, "")
	_ = parentSeg
}

func (c *PathClusterer) collapseEligible(node *trieNode, segName string) {
	if node == nil {
		return
	}
	for k, child := range node.children {
		c.collapseEligible(child, k)
	}
	if node.param != nil {
		c.collapseEligible(node.param, "")
	}
	if node == c.root || reVersion.MatchString(strings.ToLower(segName)) {
		return
	}
	if len(node.children) <= c.threshold {
		return
	}
	if allLeafOrUniformShape(node.children) {
		c.collapseChildrenToParam(node)
	}
}

func allLeafOrUniformShape(children map[string]*trieNode) bool {
	if len(children) == 0 {
		return false
	}
	allLeaves := true
	var firstSig string
	uniform := true
	for _, ch := range children {
		isLeaf := ch.terminal && len(ch.children) == 0 && ch.param == nil
		if !isLeaf {
			allLeaves = false
		}
		sig := childShapeSignature(ch)
		if firstSig == "" {
			firstSig = sig
		} else if sig != firstSig {
			uniform = false
		}
	}
	return allLeaves || (uniform && firstSig != "leaf")
}

func childShapeSignature(n *trieNode) string {
	if len(n.children) == 0 && n.param == nil {
		return "leaf"
	}
	keys := make([]string, 0, len(n.children)+1)
	for k := range n.children {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if n.param != nil {
		keys = append(keys, "{*}")
	}
	return strings.Join(keys, ",")
}

func (c *PathClusterer) ensureParamChild(node *trieNode, kind SegmentKind) *trieNode {
	if node.param == nil {
		node.param = newTrieNode()
	}
	node.param.paramSet[kind] = struct{}{}
	return node.param
}

func (c *PathClusterer) collapseChildrenToParam(node *trieNode) *trieNode {
	p := c.ensureParamChild(node, KindDynamic)
	for _, child := range node.children {
		mergeTrieNodes(p, child)
	}
	node.children = make(map[string]*trieNode)
	return p
}

func mergeTrieNodes(dst, src *trieNode) {
	if src.terminal {
		dst.terminal = true
	}
	for k := range src.paramSet {
		dst.paramSet[k] = struct{}{}
	}
	if src.param != nil {
		if dst.param == nil {
			dst.param = newTrieNode()
		}
		mergeTrieNodes(dst.param, src.param)
	}
	for seg, sc := range src.children {
		dc, ok := dst.children[seg]
		if !ok {
			dc = newTrieNode()
			dst.children[seg] = dc
		}
		mergeTrieNodes(dc, sc)
	}
}

// Template resolves rawPath against the trained trie and returns its clustered
// path template plus detected parameter kinds.
func (c *PathClusterer) Template(rawPath string) (string, map[string]SegmentKind) {
	segs := splitURLPath(rawPath)
	if len(segs) == 0 {
		return "/", nil
	}
	out := make([]string, 0, len(segs))
	params := make(map[string]SegmentKind)
	usedNames := make(map[string]int)

	cur := c.root
	prevStatic := ""
	for _, seg := range segs {
		kind := ClassifySegment(seg)
		if kind == KindStatic && cur != nil {
			if child, ok := cur.children[seg]; ok {
				out = append(out, seg)
				prevStatic = seg
				cur = child
				continue
			}
		}

		if cur != nil && cur.param != nil {
			resolvedKind := kind
			if resolvedKind == KindStatic {
				resolvedKind = dominantParamKind(cur.param.paramSet)
			}
			name := uniqueParamName(deriveParamName(prevStatic), usedNames)
			params[name] = resolvedKind
			out = append(out, "{"+name+"}")
			cur = cur.param
			continue
		}

		if kind != KindStatic {
			name := uniqueParamName(deriveParamName(prevStatic), usedNames)
			params[name] = kind
			out = append(out, "{"+name+"}")
			cur = nil
			continue
		}

		out = append(out, seg)
		prevStatic = seg
		cur = nil
	}

	return "/" + strings.Join(out, "/"), params
}

// Templates returns all unique normalized path templates currently in the trie.
func (c *PathClusterer) Templates() []string {
	set := make(map[string]struct{})
	var walk func(node *trieNode, parts []string, prevStatic string, used map[string]int)
	walk = func(node *trieNode, parts []string, prevStatic string, used map[string]int) {
		if node.terminal {
			p := "/" + strings.Join(parts, "/")
			set[p] = struct{}{}
		}
		keys := make([]string, 0, len(node.children))
		for k := range node.children {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			walk(node.children[k], append(append([]string(nil), parts...), k), k, copyCounts(used))
		}
		if node.param != nil {
			nextUsed := copyCounts(used)
			name := uniqueParamName(deriveParamName(prevStatic), nextUsed)
			walk(node.param, append(append([]string(nil), parts...), "{"+name+"}"), prevStatic, nextUsed)
		}
	}
	walk(c.root, nil, "", map[string]int{})

	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func splitURLPath(rawPath string) []string {
	trimmed := strings.Trim(rawPath, "/")
	if trimmed == "" {
		return nil
	}
	raw := strings.Split(trimmed, "/")
	out := make([]string, 0, len(raw))
	for _, s := range raw {
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

func deriveParamName(prevStatic string) string {
	if prevStatic == "" {
		return "id"
	}
	noun := strings.ToLower(prevStatic)
	if strings.HasSuffix(noun, "ies") && len(noun) > 3 {
		noun = noun[:len(noun)-3] + "y"
	} else if strings.HasSuffix(noun, "s") && len(noun) > 1 && !strings.HasSuffix(noun, "ss") {
		noun = noun[:len(noun)-1]
	}
	noun = strings.ReplaceAll(noun, "-", "_")
	return noun + "_id"
}

func uniqueParamName(base string, used map[string]int) string {
	used[base]++
	if used[base] == 1 {
		return base
	}
	return fmt.Sprintf("%s_%d", base, used[base])
}

func dominantParamKind(set map[SegmentKind]struct{}) SegmentKind {
	for _, k := range []SegmentKind{KindUUID, KindInteger, KindULID, KindHexID, KindDate, KindDynamic} {
		if _, ok := set[k]; ok {
			return k
		}
	}
	return KindDynamic
}

func copyCounts(in map[string]int) map[string]int {
	out := make(map[string]int, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}
