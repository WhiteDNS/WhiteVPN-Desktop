package session

import (
	"context"
	"errors"
	"strings"
	"testing"

	"whitevpn-desktop/internal/fragment"
	"whitevpn-desktop/internal/mihomoconf"
)

func TestAdaptiveStagesEscalateWithConfirmedCleanup(t *testing.T) {
	fragOn := fragment.Default()
	fragOn.Enabled = true
	fragOff := fragment.Default()
	fragOff.Enabled = false

	stages := []AdaptiveStage{
		{Name: "primary_tuned", Fragments: fragOn, AutoECH: true, DNSPrivacy: mihomoconf.DNSAutomatic},
		{Name: "escalated_fragment_dns", Fragments: fragOff, AutoECH: false, DNSPrivacy: mihomoconf.DNSOverHTTPS, DoHURL: "https://9.9.9.9/dns-query", DeprioritizeUDP: true, PreferPort443: true},
	}

	var events []string
	owned := &Session{}
	got, err := runAdaptiveStages(context.Background(), Options{Subscription: sampleLinks, AdaptiveStages: stages},
		func(ctx context.Context, o Options) (*Session, error) {
			if len(o.AdaptiveStages) != 0 {
				t.Fatal("nested AdaptiveStages must be cleared before calling start")
			}
			if o.Fragments.Enabled {
				events = append(events, "start-1")
				return owned, errors.New("stage 1 failed")
			}
			if o.DoHURL != "https://9.9.9.9/dns-query" || !o.DeprioritizeUDP || !o.PreferPort443 || o.AutoECH {
				t.Fatalf("stage 2 options not applied: %+v", o)
			}
			events = append(events, "start-2")
			return &Session{}, nil
		},
		func(s *Session) error {
			if s != owned {
				t.Fatal("wrong owner passed to cleanup")
			}
			events = append(events, "stop-1")
			return nil
		})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got.AdaptiveStage() != "escalated_fragment_dns" {
		t.Fatalf("expected adaptive stage escalated_fragment_dns, got %q", got.AdaptiveStage())
	}
	if strings.Join(events, ",") != "start-1,stop-1,start-2" {
		t.Fatalf("unexpected event sequence: %v", events)
	}
}

func TestAdaptiveStagesStopsOnCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	starts := 0
	owned := &Session{}
	stages := []AdaptiveStage{
		{Name: "stage-1"},
		{Name: "stage-2"},
	}
	got, err := runAdaptiveStages(ctx, Options{AdaptiveStages: stages},
		func(context.Context, Options) (*Session, error) {
			starts++
			cancel()
			return owned, context.Canceled
		},
		func(*Session) error {
			t.Fatal("cleanup must not run on caller cancellation")
			return nil
		})
	if got != owned || !errors.Is(err, context.Canceled) || starts != 1 {
		t.Fatalf("cancelled adaptive connect retried: %p %v %d", got, err, starts)
	}
}

func TestAdaptiveStagesSucceedsFirstWithoutRetry(t *testing.T) {
	starts := 0
	stages := []AdaptiveStage{
		{Name: "primary_tuned"},
		{Name: "escalated_fragment_dns"},
	}
	got, err := runAdaptiveStages(context.Background(), Options{AdaptiveStages: stages},
		func(context.Context, Options) (*Session, error) {
			starts++
			return &Session{}, nil
		},
		func(*Session) error {
			t.Fatal("cleanup must not run when Stage 1 succeeds")
			return nil
		})
	if err != nil || starts != 1 || got.AdaptiveStage() != "primary_tuned" {
		t.Fatalf("expected immediate success on Stage 1: starts=%d stage=%q err=%v", starts, got.AdaptiveStage(), err)
	}
}
