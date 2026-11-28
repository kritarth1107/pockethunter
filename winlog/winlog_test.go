package winlog

import (
	"strings"
	"testing"
	"time"
)

func TestSecurityLogons(t *testing.T) {
	evs, err := Read("../testdata/thirdparty/Security.evtx", func(e *Event) bool { return e.ID == 4624 || e.ID == 4625 }, 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 50 {
		t.Fatalf("got %d events, want the newest 50", len(evs))
	}
	if evs[0].Time.Year() < 2015 || evs[0].Computer == "" || evs[0].Get("TargetUserName") == "" {
		t.Fatalf("bad event %+v", evs[0])
	}
	txt := string(Text(evs[:1], func(t time.Time) string { return t.Format(time.RFC3339) }))
	for _, want := range []string{"Event[0]:", "Event ID: 462", "New Logon:", "Account Name:", "Logon Type:"} {
		if !strings.Contains(txt, want) {
			t.Fatalf("text lacks %q:\n%s", want, txt)
		}
	}
}

func TestServiceInstalls(t *testing.T) {
	evs, err := Read("../testdata/thirdparty/System.evtx", func(e *Event) bool { return e.ID == 7045 }, 0)
	if err != nil || len(evs) != 57 {
		t.Fatalf("got %d events, err %v", len(evs), err)
	}
	if evs[0].Get("ServiceName") == "" || evs[0].Get("ImagePath") == "" {
		t.Fatalf("service fields missing: %+v", evs[0].Data)
	}
}
