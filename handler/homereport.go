package handler

import (
	"errors"
	"net/url"
	"strings"
	"time"

	"agentdna-ratelimit-auth/db"
)

const (
	homeDay     = 24 * time.Hour
	homeMaxDays = 90
)

var (
	errHomeRange = errors.New("range must be 24h, 7d or 30d")
	errHomeBoth  = errors.New("use either range or from and to, not both")
	errHomeDates = errors.New("from and to are both required, as YYYY-MM-DD")
	errHomeOrder = errors.New("from must not be after to")
	errHomeLong  = errors.New("the range can be at most 90 days")
)

// parseHomePeriod reads /home-metrics' period: ?range=24h|7d|30d, counting
// back from now, or ?from=&to=, two UTC days, both included. nil means none
// was given. now is cut to the second, as the dates in the response are.
func parseHomePeriod(q url.Values, now time.Time) (*db.HomePeriod, error) {
	rng, from, to := q.Get("range"), q.Get("from"), q.Get("to")
	if rng == "" && from == "" && to == "" {
		return nil, nil
	}
	if rng != "" {
		if from != "" || to != "" {
			return nil, errHomeBoth
		}
		days := map[string]int{"24h": 1, "7d": 7, "30d": 30}[rng]
		if days == 0 {
			return nil, errHomeRange
		}
		return homePeriod(now.UTC().Truncate(time.Second), days), nil
	}

	first, end, err := parseDays(from, to)
	if err != nil {
		return nil, err
	}
	return homePeriod(end, int(end.Sub(first)/homeDay)), nil
}

// parseDays reads two UTC days, both included and at most 90 days in all, as
// the start of the first and the end of the last (the next day's midnight).
func parseDays(from, to string) (start, end time.Time, err error) {
	first, err1 := time.Parse(time.DateOnly, from)
	last, err2 := time.Parse(time.DateOnly, to)
	switch {
	case err1 != nil || err2 != nil:
		err = errHomeDates
	case first.After(last):
		err = errHomeOrder
	case int(last.Sub(first)/homeDay)+1 > homeMaxDays:
		err = errHomeLong
	default:
		return first, last.Add(homeDay), nil
	}
	return time.Time{}, time.Time{}, err
}

// homePeriod is the days up to end, in hourly slots for one day and daily
// ones otherwise.
func homePeriod(end time.Time, days int) *db.HomePeriod {
	p := &db.HomePeriod{Start: end.Add(-time.Duration(days) * homeDay), End: end, Slot: homeDay}
	if days == 1 {
		p.Slot = time.Hour
	}
	return p
}

// homeChecks are incident counts by the check that raised them.
type homeChecks struct {
	Grade int `json:"grade"`
	Cbac  int `json:"cbac"`
	Safe  int `json:"safe"`
	Other int `json:"other"`
}

func (c *homeChecks) add(code, n int) {
	switch {
	case code == 1001:
		c.Safe += n
	case code >= 2000 && code <= 2999:
		c.Grade += n
	case code >= 3000 && code <= 3999, code >= 9000 && code <= 9199:
		c.Cbac += n
	default: // including 0, an incident stored without a code
		c.Other += n
	}
}

func (c homeChecks) total() int { return c.Grade + c.Cbac + c.Safe + c.Other }

type homeCheckCount struct {
	Count    int `json:"count"`
	Previous int `json:"previous"`
}

type homeUsageJSON struct {
	Total        int `json:"total"`
	Active       int `json:"active"`
	WithIncident int `json:"withIncident"`
}

type homeErrorJSON struct {
	Code     int    `json:"code"`
	Title    string `json:"title"`
	Severity string `json:"severity"`
	Count    int    `json:"count"`
}

type homeSlotJSON struct {
	Start time.Time `json:"start"`
	homeChecks
}

type homeToolJSON struct {
	KeyHash string `json:"keyHash"`
	Name    string `json:"name"`
}

type homeIncidentJSON struct {
	InteractionID string         `json:"interactionID"`
	IntentID      string         `json:"intentID"`
	Prompt        string         `json:"prompt"`
	Code          int            `json:"code"`
	Title         string         `json:"title"`
	Severity      string         `json:"severity"`
	Time          time.Time      `json:"time"`
	Agents        []db.IntentApp `json:"agents"`
	Tools         []homeToolJSON `json:"tools"`
	Apps          []db.HomeApp   `json:"apps"` // never null: read from a JSON array
}

type homeCriticalJSON struct {
	IntentID      string    `json:"intentID"`
	Title         string    `json:"title"`
	Message       string    `json:"message"`
	FromName      string    `json:"fromName"`
	ToName        string    `json:"toName"`
	Time          time.Time `json:"time"`
	CriticalCount int       `json:"criticalCount"`
}

type homeReportJSON struct {
	Start         time.Time `json:"start"`
	End           time.Time `json:"end"`
	PreviousStart time.Time `json:"previousStart"`
	Intents       struct {
		Total        int `json:"total"`
		WithIncident int `json:"withIncident"`
	} `json:"intents"`
	Agents    homeUsageJSON `json:"agents"`
	Tools     homeUsageJSON `json:"tools"`
	Apps      homeUsageJSON `json:"apps"`
	Incidents struct {
		Total         int `json:"total"`
		PreviousTotal int `json:"previousTotal"`
		ByCheck       struct {
			Grade homeCheckCount `json:"grade"`
			Cbac  homeCheckCount `json:"cbac"`
			Safe  homeCheckCount `json:"safe"`
			Other homeCheckCount `json:"other"`
		} `json:"byCheck"`
		TopErrors []homeErrorJSON `json:"topErrors"`
	} `json:"incidents"`
	Timeline        []homeSlotJSON     `json:"timeline"`
	LatestIncidents []homeIncidentJSON `json:"latestIncidents"`
	LatestCritical  *homeCriticalJSON  `json:"latestCritical"`
}

// homeSeverity is an error_code.json severity as Home shows it: critical,
// high, medium or low. "Warning", the advisory codes and untracked ones, is
// low.
func homeSeverity(s string) string {
	switch s = strings.ToLower(s); s {
	case "critical", "high", "medium":
		return s
	}
	return "low"
}

// criticalCodes are the error_code.json codes of critical severity.
func (h *Handler) criticalCodes() []int64 {
	codes := []int64{}
	for code, rec := range h.threatCodes {
		if homeSeverity(rec.Severity) == "critical" {
			codes = append(codes, int64(code))
		}
	}
	return codes
}

// homeReportJSON renders r. Every incident count in it is summed from r.Slots
// and r.Previous, so the checks and the timeline add up to the total.
func (h *Handler) homeReportJSON(r *db.HomeReport, p db.HomePeriod) *homeReportJSON {
	out := &homeReportJSON{
		Start:           p.Start,
		End:             p.End,
		PreviousStart:   p.PreviousStart(),
		Agents:          homeUsageJSON(r.Agents),
		Tools:           homeUsageJSON(r.Tools),
		Apps:            homeUsageJSON(r.Apps),
		Timeline:        make([]homeSlotJSON, p.Slots()),
		LatestIncidents: make([]homeIncidentJSON, 0, len(r.Latest)),
	}
	out.Intents.Total = r.IntentsTotal
	out.Intents.WithIncident = r.IntentsWithIncident

	for i := range out.Timeline {
		out.Timeline[i].Start = p.Start.Add(time.Duration(i) * p.Slot)
	}
	var now, before homeChecks
	critical := 0
	for _, s := range r.Slots {
		out.Timeline[s.Slot].add(s.Code, s.Count)
		now.add(s.Code, s.Count)
		if homeSeverity(h.warningInfo(int64(s.Code)).Severity) == "critical" {
			critical += s.Count
		}
	}
	for _, c := range r.Previous {
		before.add(c.Code, c.Count)
	}
	inc := &out.Incidents
	inc.Total, inc.PreviousTotal = now.total(), before.total()
	inc.ByCheck.Grade = homeCheckCount{now.Grade, before.Grade}
	inc.ByCheck.Cbac = homeCheckCount{now.Cbac, before.Cbac}
	inc.ByCheck.Safe = homeCheckCount{now.Safe, before.Safe}
	inc.ByCheck.Other = homeCheckCount{now.Other, before.Other}

	inc.TopErrors = make([]homeErrorJSON, 0, len(r.TopErrors))
	for _, c := range r.TopErrors {
		rec := h.warningInfo(int64(c.Code))
		inc.TopErrors = append(inc.TopErrors, homeErrorJSON{
			Code: c.Code, Title: rec.Title, Severity: homeSeverity(rec.Severity), Count: c.Count,
		})
	}
	for _, i := range r.Latest {
		rec := h.warningInfo(int64(i.Code))
		tools := make([]homeToolJSON, 0, len(i.Tools))
		for _, t := range i.Tools {
			tools = append(tools, homeToolJSON{KeyHash: t.DID, Name: t.Name})
		}
		out.LatestIncidents = append(out.LatestIncidents, homeIncidentJSON{
			InteractionID: i.InteractionID,
			IntentID:      i.IntentID,
			Prompt:        i.Prompt,
			Code:          i.Code,
			Title:         rec.Title,
			Severity:      homeSeverity(rec.Severity),
			Time:          i.Time.UTC(),
			Agents:        orEmptyApps(i.Agents),
			Tools:         tools,
			Apps:          i.Apps,
		})
	}
	if c := r.LatestCritical; c != nil {
		out.LatestCritical = &homeCriticalJSON{
			IntentID:      c.IntentID,
			Title:         h.warningInfo(int64(c.Code)).Title,
			Message:       c.Message,
			FromName:      c.FromName,
			ToName:        c.ToName,
			Time:          c.Time.UTC(),
			CriticalCount: critical,
		}
	}
	return out
}
