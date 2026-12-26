package session

import (
	"context"
	"fmt"
	"net"
	"time"

	"whitevpn-desktop/internal/fragment"
)

// A retry may start only after the previous engine has confirmed cleanup.
// On cleanup failure the partial session remains owned by the main manager.
func stopSessionWithTunWait(opts Options) func(*Session) error {
	return func(s *Session) error {
		cleanup, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if err := s.Stop(cleanup); err != nil {
			return err
		}
		if !opts.Tun.Enabled {
			return nil
		}
		for {
			interfaces, err := net.Interfaces()
			if err != nil {
				return err
			}
			present := false
			for _, iface := range interfaces {
				if iface.Name == opts.Tun.Device {
					present = true
					break
				}
			}
			if !present {
				return nil
			}
			select {
			case <-cleanup.Done():
				return fmt.Errorf("the previous tunnel adapter is still present")
			case <-time.After(100 * time.Millisecond):
			}
		}
	}
}

func connectFragmentVariants(ctx context.Context, opts Options, start func(context.Context, Options) (*Session, error)) (*Session, error) {
	return runFragmentVariants(ctx, opts, start, stopSessionWithTunWait(opts))
}

func connectAdaptiveStages(ctx context.Context, opts Options, start func(context.Context, Options) (*Session, error)) (*Session, error) {
	return runAdaptiveStages(ctx, opts, start, stopSessionWithTunWait(opts))
}

func runAdaptiveStages(ctx context.Context, opts Options, start func(context.Context, Options) (*Session, error), stop func(*Session) error) (*Session, error) {
	stages := opts.AdaptiveStages
	for i, stage := range stages {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		next := opts.Clone()
		next.AdaptiveStages = nil
		next.Fragments = stage.Fragments
		if next.Fragments.Enabled {
			valid, err := fragment.Validate(next.Fragments)
			if err != nil {
				if i == len(stages)-1 {
					return nil, fmt.Errorf("adaptive stage %s fragment settings: %w", stage.Name, err)
				}
				continue
			}
			next.Fragments = valid
		}
		next.AutoECH = stage.AutoECH
		if stage.DNSPrivacy != "" {
			next.DNSPrivacy = stage.DNSPrivacy
		}
		if stage.DoHURL != "" {
			next.DoHURL = stage.DoHURL
		}
		if stage.DoTEndpoint != "" {
			next.DoTEndpoint = stage.DoTEndpoint
		}
		next.FrontingIP = stage.FrontingIP
		next.DeprioritizeUDP = stage.DeprioritizeUDP
		next.PreferPort443 = stage.PreferPort443

		attemptCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
		if opts.CoreStdout != nil {
			fmt.Fprintf(opts.CoreStdout, "FilterNet adaptive: trying stage %s (%d/%d)\n", stage.Name, i+1, len(stages))
		}
		s, err := start(attemptCtx, next)
		cancel()
		if err == nil {
			if s != nil {
				s.adaptiveStage = stage.Name
				if next.Fragments.Enabled {
					s.fragmentMode = stage.Name
				}
			}
			if opts.CoreStdout != nil {
				fmt.Fprintf(opts.CoreStdout, "FilterNet adaptive: connected on stage %s (%d/%d)\n", stage.Name, i+1, len(stages))
			}
			return s, nil
		}
		if i == len(stages)-1 || ctx.Err() != nil {
			return s, err
		}
		if s != nil {
			if cleanupErr := stop(s); cleanupErr != nil {
				return s, fmt.Errorf("adaptive stage %s failed and cleanup could not be confirmed: %w", stage.Name, cleanupErr)
			}
		}
		if opts.CoreStdout != nil {
			fmt.Fprintf(opts.CoreStdout, "FilterNet adaptive: stage %s failed; escalating to %s\n", stage.Name, stages[i+1].Name)
		}
	}
	return nil, fmt.Errorf("no adaptive connection stage succeeded")
}

func runFragmentVariants(ctx context.Context, opts Options, start func(context.Context, Options) (*Session, error), stop func(*Session) error) (*Session, error) {
	if opts.Fragments.Enabled {
		valid, err := fragment.Validate(opts.Fragments)
		if err != nil {
			return nil, fmt.Errorf("fragment settings: %w", err)
		}
		opts.Fragments = valid
	}
	variants := fragment.StartupVariants(opts.Fragments)
	for i, variant := range variants {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		next := opts.Clone()
		next.Fragments = variant.Settings
		attemptCtx := ctx
		cancel := func() {}
		if opts.Fragments.Enabled {
			attemptCtx, cancel = context.WithTimeout(ctx, 90*time.Second)
			if opts.CoreStdout != nil {
				fmt.Fprintf(opts.CoreStdout, "Fragments: connecting with %s settings\n", variant.Name)
			}
		}
		s, err := start(attemptCtx, next)
		cancel()
		if err == nil {
			if s != nil && opts.Fragments.Enabled {
				s.fragmentMode = variant.Name
			}
			return s, nil
		}
		if i == len(variants)-1 || ctx.Err() != nil {
			return s, err
		}
		if s != nil {
			if cleanupErr := stop(s); cleanupErr != nil {
				return s, fmt.Errorf("fragment attempt failed and cleanup could not be confirmed: %w", cleanupErr)
			}
		}
		if opts.CoreStdout != nil {
			fmt.Fprintf(opts.CoreStdout, "Fragments: %s failed; retrying %s\n", variant.Name, variants[i+1].Name)
		}
	}
	return nil, fmt.Errorf("no fragment startup variant succeeded")
}
