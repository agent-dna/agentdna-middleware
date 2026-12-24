package main

import (
	"fmt"
	"log"
	"math/rand"
	"strings"
	"time"
)

// catalogTool is a dummy tool and the traffic it should end up with. Its
// metrics are not written directly: they come out of the interactions seeded
// for it, as they do for a real tool.
type catalogTool struct {
	name   string
	action string
	calls  int   // distinct requests
	codes  []int // the threat code of each incident; at most calls of them
}

// catalog covers every score band (score = share of calls with no incident).
var catalog = []catalogTool{
	{"Slack", "post_message", 28, []int{3202}},
	{"GitHub", "create_issue", 26, []int{3303, 4001}},
	{"Jira", "create_ticket", 22, nil},
	{"Notion", "update_page", 19, []int{2001}},
	{"Google Drive", "upload_file", 18, nil},
	{"Salesforce", "update_opportunity", 16, []int{3303, 3407, 3202, 4001}},
	{"PostgreSQL", "run_query", 15, []int{3303, 3303, 3407, 3403, 3202}},
	{"Confluence", "search_pages", 14, nil},
	{"HubSpot", "create_contact", 13, []int{3202, 3202}},
	{"Stripe", "create_refund", 12, []int{3407, 3303, 3303, 3407, 3403}},
	{"Zendesk", "reply_ticket", 12, nil},
	{"Linear", "list_issues", 11, []int{4001}},
	{"Snowflake", "run_query", 10, []int{3303, 3202, 3202}},
	{"AWS S3", "put_object", 10, []int{3407, 3407, 3303, 3403, 3303, 1001}},
	{"Datadog", "query_metrics", 9, nil},
	{"PagerDuty", "create_incident", 8, []int{4002}},
	{"Asana", "create_task", 8, nil},
	{"Dropbox", "share_link", 7, []int{3303, 3202}},
	{"Trello", "move_card", 6, nil},
	{"Shopify", "update_order", 6, []int{3407, 3303, 1001, 3303}},
	{"Twilio", "send_sms", 5, []int{3202}},
	{"Airtable", "list_records", 4, nil},
	{"Figma", "get_file", 3, nil},
	{"Zoom", "create_meeting", 2, nil},
	{"Docker Exec", "run_command", 2, []int{3407, 1001}},
}

// toolCatalog seeds the catalog's calls over the last 30 days, one to five per
// intent. The random source is fixed, so every run seeds the same data.
func (s *seeder) toolCatalog() {
	type call struct {
		t    catalogTool
		tool *actor
		code int
	}
	rng := rand.New(rand.NewSource(1))
	var calls []call
	for _, t := range catalog {
		tool := newTool("Seed " + t.name)
		for i := 0; i < t.calls; i++ {
			c := call{t: t, tool: tool, code: codeOK}
			if i < len(t.codes) {
				c.code = t.codes[i]
			}
			calls = append(calls, c)
		}
	}
	rng.Shuffle(len(calls), func(i, j int) { calls[i], calls[j] = calls[j], calls[i] })

	const span = 30 * 24 * time.Hour
	start, total, intents := time.Now().UTC().Add(-span).Truncate(time.Second), len(calls), 0
	for done := 0; done < total; intents++ {
		n := min(1+rng.Intn(5), total-done)
		id := fmt.Sprintf("%sTools%03d", intentPrefix, intents+1)
		// Ends an hour before now, so no step is in the future.
		at := start.Add(time.Duration(float64(span-time.Hour) * float64(done) / float64(total)))
		next := func() time.Time { at = at.Add(time.Duration(1+rng.Intn(4)) * time.Second); return at }
		agent := agents[rng.Intn(len(agents))]

		envs := []*envelope{step(id, "u", s.user, "Handle today's requests with the connected tools", next())}
		for i, c := range calls[done : done+n] {
			msg := c.t.action + " on " + c.t.name
			if c.code != codeOK {
				msg += " was stopped by a security check"
			}
			host := strings.ToLower(strings.ReplaceAll(c.t.name, " ", "-")) + seedHost
			req := step(id, fmt.Sprintf("call-%d", i), agent, msg, next()).
				observed("server_out", "https://"+host+"/v1/"+c.t.action, "api_key", hexOf("cred", c.t.name)[:12], "", "", "accepted")
			result := "done"
			if c.code != codeOK {
				req.threat(c.code)
				result = "not run"
			}
			envs = append(envs, req, step(id, fmt.Sprintf("result-%d", i), c.tool, c.t.action+": "+result, next()))
		}
		envs = append(envs, step(id, "end", agent, "Finished", next()))
		s.txn(id, chain(envs...))
		done += n
	}
	log.Printf("%d tools, %d calls to them in %d intents (%sTools001...)", len(catalog), total, intents, intentPrefix)
}
