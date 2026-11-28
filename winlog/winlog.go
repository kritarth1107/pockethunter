// Package winlog reads Windows event log files (.evtx) copied from a disk
// that was not running. It wraps Velocidex evtx (Apache-2.0) and turns
// records into the plain-text layout of `wevtutil qe /f:text`, so the
// analyzer parses boot-mode and live collections with the same code.
package winlog

import (
	"fmt"
	"math"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/Velocidex/ordereddict"
	"www.velocidex.com/golang/evtx"
)

// Event is one event record.
type Event struct {
	Channel, Provider, Computer string
	ID                          int
	Record                      uint64
	Time                        time.Time
	Data                        []KV // EventData / UserData fields, in order
}

// KV is one named field.
type KV struct{ K, V string }

// Get returns a field value ("" when missing).
func (e *Event) Get(k string) string {
	for _, kv := range e.Data {
		if strings.EqualFold(kv.K, k) {
			return kv.V
		}
	}
	return ""
}

// Read returns up to max events (the newest ones) for which keep returns
// true; keep == nil keeps all. Damaged chunks are skipped.
func Read(path string, keep func(*Event) bool, max int) (out []Event, err error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("damaged event log: %v", r)
		}
	}()
	chunks, err := evtx.GetChunks(f)
	if err != nil {
		return nil, err
	}
	for _, c := range chunks {
		recs, _ := c.Parse(0)
		for _, r := range recs {
			e := convert(r)
			if e == nil || keep != nil && !keep(e) {
				continue
			}
			out = append(out, *e)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Record < out[j].Record })
	if max > 0 && len(out) > max {
		out = out[len(out)-max:]
	}
	return out, nil
}

func convert(r *evtx.EventRecord) *Event {
	root, ok := r.Event.(*ordereddict.Dict)
	if !ok {
		return nil
	}
	ev, ok := dict(root, "Event")
	if !ok {
		return nil
	}
	sys, ok := dict(ev, "System")
	if !ok {
		return nil
	}
	e := &Event{Record: r.Header.RecordID}
	if p, ok := dict(sys, "Provider"); ok {
		e.Provider = str(get(p, "Name"))
	}
	switch id := get(sys, "EventID").(type) {
	case *ordereddict.Dict:
		e.ID = int(num(get(id, "Value")))
	default:
		e.ID = int(num(id))
	}
	if tc, ok := dict(sys, "TimeCreated"); ok {
		if f := num(get(tc, "SystemTime")); f > 0 {
			sec, frac := math.Modf(f)
			e.Time = time.Unix(int64(sec), int64(frac*1e9)).UTC()
		}
	}
	e.Channel = str(get(sys, "Channel"))
	e.Computer = str(get(sys, "Computer"))
	for _, part := range []string{"EventData", "UserData"} {
		if d, ok := dict(ev, part); ok {
			flatten(d, "", &e.Data)
		}
	}
	return e
}

func flatten(d *ordereddict.Dict, prefix string, out *[]KV) {
	for _, k := range d.Keys() {
		v, _ := d.Get(k)
		switch x := v.(type) {
		case *ordereddict.Dict:
			// UserData wraps fields in one element (e.g. EventXML); skip its name.
			flatten(x, prefix, out)
		case []interface{}:
			for i, it := range x {
				*out = append(*out, KV{fmt.Sprintf("%s%s%d", prefix, k, i+1), str(it)})
			}
		default:
			*out = append(*out, KV{prefix + k, str(x)})
		}
	}
}

func dict(d *ordereddict.Dict, k string) (*ordereddict.Dict, bool) {
	v, ok := d.Get(k)
	if !ok {
		return nil, false
	}
	x, ok := v.(*ordereddict.Dict)
	return x, ok
}

func get(d *ordereddict.Dict, k string) any { v, _ := d.Get(k); return v }

func num(v any) float64 {
	switch x := v.(type) {
	case float64:
		return x
	case float32:
		return float64(x)
	case int:
		return float64(x)
	case int64:
		return float64(x)
	case uint64:
		return float64(x)
	case uint32:
		return float64(x)
	case uint16:
		return float64(x)
	case uint8:
		return float64(x)
	case int32:
		return float64(x)
	}
	return 0
}

func str(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return strings.TrimRight(x, "\x00")
	case float64:
		if x == math.Trunc(x) {
			return fmt.Sprintf("%.0f", x)
		}
	}
	return fmt.Sprint(v)
}

// Text renders events in the `wevtutil qe /f:text` layout. date formats
// each event time (for example in the suspect PC's time zone).
func Text(events []Event, date func(time.Time) string) []byte {
	var b strings.Builder
	for i, e := range events {
		fmt.Fprintf(&b, "Event[%d]:\n  Log Name: %s\n  Source: %s\n  Date: %s\n  Event ID: %d\n  Computer: %s\n  Description: \n%s\n\n",
			i, e.Channel, e.Provider, date(e.Time), e.ID, e.Computer, description(&e))
	}
	return []byte(b.String())
}

// description writes the fields the analyzer looks for under the labels
// Windows uses in its rendered messages.
func description(e *Event) string {
	var b strings.Builder
	line := func(k, v string) {
		if v != "" {
			fmt.Fprintf(&b, "\t%s:\t%s\n", k, v)
		}
	}
	switch {
	case e.Channel == "Security" && (e.ID == 4624 || e.ID == 4625 || e.ID == 4648):
		b.WriteString(map[int]string{4624: "An account was successfully logged on.", 4625: "An account failed to log on.",
			4648: "A logon was attempted using explicit credentials."}[e.ID] + "\n\nNew Logon:\n")
		line("Account Name", e.Get("TargetUserName"))
		line("Account Domain", e.Get("TargetDomainName"))
		b.WriteString("\nLogon Information:\n")
		line("Logon Type", e.Get("LogonType"))
		b.WriteString("\nNetwork Information:\n")
		line("Workstation Name", e.Get("WorkstationName"))
		line("Source Network Address", e.Get("IpAddress"))
		line("Process Name", e.Get("ProcessName"))
		return b.String()
	case e.Channel == "Security" && e.ID == 4720:
		b.WriteString("A user account was created.\n\nNew Account:\n")
		line("Account Name", e.Get("TargetUserName"))
		return b.String()
	case e.Channel == "Security" && e.ID == 4732:
		b.WriteString("A member was added to a security-enabled local group.\n\nMember:\n")
		m := e.Get("MemberName")
		if m == "" || m == "-" {
			m = e.Get("MemberSid")
		}
		line("Account Name", m)
		line("Group Name", e.Get("TargetUserName"))
		return b.String()
	case strings.HasSuffix(e.Channel, "LocalSessionManager/Operational"):
		b.WriteString(map[int]string{21: "Remote Desktop Services: Session logon succeeded:", 22: "Remote Desktop Services: Shell start notification received:",
			24: "Remote Desktop Services: Session has been disconnected:", 25: "Remote Desktop Services: Session reconnection succeeded:"}[e.ID] + "\n")
		line("User", e.Get("User"))
		line("Session ID", e.Get("SessionID"))
		line("Source Network Address", e.Get("Address"))
		return b.String()
	case strings.HasSuffix(e.Channel, "RemoteConnectionManager/Operational") && e.ID == 1149:
		b.WriteString("Remote Desktop Services: User authentication succeeded:\n")
		line("User", e.Get("Param1"))
		line("Domain", e.Get("Param2"))
		line("Source Network Address", e.Get("Param3"))
		return b.String()
	case strings.HasSuffix(e.Channel, "PowerShell/Operational") && e.ID == 4104:
		return "Creating Scriptblock text:\n" + e.Get("ScriptBlockText") + "\n"
	case e.Channel == "System" && e.ID == 7045:
		b.WriteString("A service was installed in the system.\n")
		line("Service Name", e.Get("ServiceName"))
		line("Service File Name", e.Get("ImagePath"))
		line("Service Start Type", e.Get("StartType"))
		line("Service Account", e.Get("AccountName"))
		return b.String()
	}
	for _, kv := range e.Data {
		line(kv.K, kv.V)
	}
	return b.String()
}
