package ui

import (
	"encoding/json"
	"fmt"

	"github.com/juhanimerilehto/artex-lite-hornet/internal/store"
)

// Layout of the exploration graph as a three-column SVG:
// goal -> intents -> what each intent yielded (facts, findings).

const (
	colGoal, colIntent, colChild = 16, 300, 600
	boxW, boxH, rowGap           = 248, 40, 12
	labelMax                     = 34
)

type gBox struct {
	X, Y, W, H int
	Label      string
	Sub        string
	Class      string // CSS class: kind and state
	Href       string // optional link
}

type gLine struct{ X1, Y1, X2, Y2 int }

type graphView struct {
	Width, Height int
	Boxes         []gBox
	Lines         []gLine
	Empty         bool
}

func payloadString(raw json.RawMessage, keys ...string) string {
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil {
		return ""
	}
	for _, k := range keys {
		if s, ok := m[k].(string); ok && s != "" {
			return s
		}
	}
	return ""
}

func payloadInt(raw json.RawMessage, key string) int64 {
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil {
		return 0
	}
	if f, ok := m[key].(float64); ok {
		return int64(f)
	}
	return 0
}

func clipRunes(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}

func buildGraph(nodes []store.Node, edges []store.Edge) graphView {
	byID := map[int64]store.Node{}
	var goal *store.Node
	var intents []store.Node
	for _, n := range nodes {
		byID[n.ID] = n
		switch n.Kind {
		case "goal":
			if goal == nil {
				n := n
				goal = &n
			}
		case "intent":
			if n.State != "deleted" {
				intents = append(intents, n)
			}
		}
	}
	children := map[int64][]store.Node{}
	for _, e := range edges {
		if e.Rel == "yields" {
			if c, ok := byID[e.Dst]; ok {
				children[e.Src] = append(children[e.Src], c)
			}
		}
	}
	g := graphView{Width: colChild + boxW + 16}
	if goal == nil && len(intents) == 0 {
		g.Empty, g.Height = true, 80
		return g
	}
	y := 16
	var intentMids []int
	for _, in := range intents {
		kids := children[in.ID]
		rows := max(1, len(kids))
		blockH := rows*(boxH+rowGap) - rowGap
		iy := y + (blockH-boxH)/2
		g.Boxes = append(g.Boxes, gBox{X: colIntent, Y: iy, W: boxW, H: boxH,
			Label: clipRunes(fmt.Sprintf("#%d %s", in.ID, payloadString(in.Payload, "title")), labelMax),
			Sub:   in.State, Class: "intent " + in.State, Href: fmt.Sprintf("/#intent-%d", in.ID)})
		intentMids = append(intentMids, iy+boxH/2)
		for k, c := range kids {
			cy := y + k*(boxH+rowGap)
			b := gBox{X: colChild, Y: cy, W: boxW, H: boxH, Class: c.Kind + " " + c.State}
			switch c.Kind {
			case "finding":
				b.Label = clipRunes(payloadString(c.Payload, "title"), labelMax)
				b.Sub = "finding"
				if id := payloadInt(c.Payload, "finding_id"); id > 0 {
					b.Href = fmt.Sprintf("/findings/%d", id)
				}
			default:
				b.Label = clipRunes(payloadString(c.Payload, "text", "title"), labelMax)
				b.Sub = c.Kind
			}
			g.Boxes = append(g.Boxes, b)
			g.Lines = append(g.Lines, gLine{colIntent + boxW, iy + boxH/2, colChild, cy + boxH/2})
		}
		y += blockH + 2*rowGap
	}
	g.Height = max(y, 16+boxH+16)
	if goal != nil {
		gy := (g.Height - boxH) / 2
		if len(intentMids) > 0 {
			gy = (intentMids[0]+intentMids[len(intentMids)-1])/2 - boxH/2
		}
		g.Boxes = append(g.Boxes, gBox{X: colGoal, Y: gy, W: boxW, H: boxH,
			Label: clipRunes(payloadString(goal.Payload, "text"), labelMax), Sub: "goal · " + goal.State, Class: "goal"})
		for _, m := range intentMids {
			g.Lines = append(g.Lines, gLine{colGoal + boxW, gy + boxH/2, colIntent, m})
		}
	}
	return g
}
