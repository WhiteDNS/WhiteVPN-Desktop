package main

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	wailsruntime "github.com/wailsapp/wails/v2/pkg/runtime"

	"whitevpn-desktop/internal/filternetdiag"
	"whitevpn-desktop/internal/fragment"
	"whitevpn-desktop/internal/model"
	"whitevpn-desktop/internal/sessionmanager"
)

func (a *App) ensureFilterNetInit() {
	a.filternetMu.Lock()
	defer a.filternetMu.Unlock()
	if a.filternetState.Status == "" {
		a.filternetState = filternetdiag.IdleState()
	}
	if a.filternetCache == nil && a.configDir != "" {
		a.filternetCache = filternetdiag.NewCache(a.configDir)
	}
}

func (a *App) GetFilterNetRegions() []filternetdiag.RegionInfo {
	return filternetdiag.AvailableRegions()
}

func (a *App) GetFilterNetState() filternetdiag.State {
	a.ensureFilterNetInit()
	a.filternetMu.Lock()
	defer a.filternetMu.Unlock()
	return cloneFilterNetState(a.filternetState)
}

func (a *App) StartFilterNetScan(region string, quick bool) (filternetdiag.State, error) {
	a.ensureFilterNetInit()
	normRegion := filternetdiag.NormalizeRegionID(region)
	mode := filternetdiag.ModeFull
	if quick {
		mode = filternetdiag.ModeQuick
	}
	vpnActive := a.connectionManager().Snapshot().Phase == sessionmanager.Connected

	ctx, cancel := context.WithCancel(context.Background())

	a.filternetMu.Lock()
	if a.filternetCancel != nil {
		a.filternetCancel()
	}
	a.filternetRunID++
	runID := a.filternetRunID
	a.filternetCancel = cancel
	a.filternetState = filternetdiag.State{
		Status: "running",
		Region: normRegion,
		Mode:   string(mode),
		Progress: filternetdiag.ProgressEvent{
			Phase:     "starting",
			Completed: 2,
			Total:     100,
			Message:   "Starting FilterNet diagnostics",
			Running:   true,
		},
		VPNActiveWarning: vpnActive,
	}
	snapshot := cloneFilterNetState(a.filternetState)
	a.filternetMu.Unlock()

	a.emit("filternet:state", snapshot)

	go func() {
		defer cancel()
		outcome, err := filternetdiag.RunScan(ctx, normRegion, mode, vpnActive, func(p filternetdiag.ProgressEvent) {
			a.filternetMu.Lock()
			if a.filternetRunID != runID {
				a.filternetMu.Unlock()
				return
			}
			a.filternetState.Progress = p
			prog := p
			a.filternetMu.Unlock()
			a.emit("filternet:progress", prog)
		})

		a.filternetMu.Lock()
		if a.filternetRunID != runID {
			a.filternetMu.Unlock()
			return
		}
		a.filternetCancel = nil
		if err != nil {
			if ctx.Err() != nil {
				a.filternetState.Status = "cancelled"
				a.filternetState.Error = ""
				a.filternetState.Progress = filternetdiag.ProgressEvent{Phase: "cancelled", Completed: 0, Total: 100, Running: false}
			} else {
				a.filternetState.Status = "failed"
				a.filternetState.Error = model.PublicText(err.Error())
				a.filternetState.Progress = filternetdiag.ProgressEvent{Phase: "failed", Completed: 0, Total: 100, Running: false}
			}
			out := cloneFilterNetState(a.filternetState)
			a.filternetMu.Unlock()
			a.emit("filternet:state", out)
			return
		}

		sum := outcome.Summary
		rec := outcome.Recommendation
		a.filternetOutcome = outcome
		a.filternetState = filternetdiag.State{
			Status: "completed",
			Region: normRegion,
			Mode:   string(mode),
			Progress: filternetdiag.ProgressEvent{
				Phase:     "done",
				Completed: 100,
				Total:     100,
				Message:   "Diagnostics complete",
				Running:   false,
			},
			Summary:          &sum,
			Recommendation:   &rec,
			CanExportHTML:    outcome.Report != nil,
			VPNActiveWarning: vpnActive,
		}
		cache := a.filternetCache
		out := cloneFilterNetState(a.filternetState)
		a.filternetMu.Unlock()

		// Only cache raw ISP scans so VPN-routed diagnostics never poison pre-flight.
		if !vpnActive && cache != nil {
			cache.Put(filternetdiag.CacheEntry{
				Fingerprint: sum.NetworkFingerprint,
				Region:      normRegion,
				StoredAt:    time.Now().UTC(),
				IsPartial:   sum.IsPartial,
				Summary:     sum,
			})
		}

		a.appendRuntimeLog(fmt.Sprintf("FilterNet scan (%s/%s): score=%d severity=%s verdict=%s evasion=%s flags=%v",
			normRegion, mode, sum.Score, sum.Severity, sum.Verdict, sum.Evasion, sum.Flags))
		a.emit("filternet:state", out)
	}()

	return snapshot, nil
}

func (a *App) CancelFilterNetScan() filternetdiag.State {
	a.ensureFilterNetInit()
	a.filternetMu.Lock()
	cancel := a.filternetCancel
	a.filternetCancel = nil
	if a.filternetState.Status == "running" {
		a.filternetRunID++
		a.filternetState.Status = "cancelled"
		a.filternetState.Progress = filternetdiag.ProgressEvent{Phase: "cancelled", Completed: 0, Total: 100, Running: false}
	}
	out := cloneFilterNetState(a.filternetState)
	a.filternetMu.Unlock()

	if cancel != nil {
		cancel()
	}
	a.emit("filternet:state", out)
	return out
}

func (a *App) ApplyFilterNetRecommendation() (model.AppState, error) {
	a.ensureFilterNetInit()
	a.filternetMu.Lock()
	rec := a.filternetState.Recommendation
	a.filternetMu.Unlock()
	if rec == nil {
		return a.GetAppState(), fmt.Errorf("run a FilterNet scan before applying recommendations")
	}

	a.mu.Lock()
	next := model.CloneWhiteVPNSettings(a.state.WhiteVPN)
	a.mu.Unlock()

	if rec.EnableFragment {
		if rec.FragmentMicroSplit {
			next.Fragments = fragment.Settings{
				Enabled: true,
				RawJSON: filternetdiag.MicroSplitFragmentJSON,
				ALPN:    "http/1.1",
			}
		} else {
			presets := fragment.Presets()
			next.Fragments = fragment.Settings{
				Enabled: true,
				RawJSON: presets[2],
				ALPN:    "http/1.1",
			}
		}
		if valid, err := fragment.Validate(next.Fragments); err == nil {
			next.Fragments = valid
		}
	} else {
		next.Fragments.Enabled = false
	}

	if rec.DisableAutoECH {
		next.AutoECH = false
	}

	switch rec.DNSMode {
	case model.DNSPrivacyDoH:
		if strings.TrimSpace(rec.DoHURL) != "" {
			next.DNSPrivacy.Mode = model.DNSPrivacyDoH
			next.DNSPrivacy.DoHURL = rec.DoHURL
		}
	case model.DNSPrivacyDoT:
		if strings.TrimSpace(rec.DoTEndpoint) != "" {
			next.DNSPrivacy.Mode = model.DNSPrivacyDoT
			next.DNSPrivacy.DoTEndpoint = rec.DoTEndpoint
		}
	default:
		next.DNSPrivacy.Mode = model.DNSPrivacyAutomatic
	}

	saved, err := a.SaveWhiteVPNSettings(next)
	if err != nil {
		return saved, err
	}
	a.appendRuntimeLog(fmt.Sprintf("FilterNet recommendation applied: frag=%t microSplit=%t autoEch=%t dns=%s",
		next.Fragments.Enabled, rec.FragmentMicroSplit, next.AutoECH, next.DNSPrivacy.Mode))
	return saved, nil
}

func (a *App) ExportFilterNetHTML() (string, error) {
	a.ensureFilterNetInit()
	a.filternetMu.Lock()
	outcome := a.filternetOutcome
	a.filternetMu.Unlock()
	if outcome == nil || outcome.Report == nil {
		return "", fmt.Errorf("no FilterNet report available to export")
	}
	if a.ctx == nil {
		return "", fmt.Errorf("file picker is unavailable")
	}

	data, err := filternetdiag.RenderHTMLReport(outcome.Report)
	if err != nil {
		return "", err
	}

	path, err := wailsruntime.SaveFileDialog(a.ctx, wailsruntime.SaveDialogOptions{
		Title:           "Export FilterNet HTML report",
		DefaultFilename: "whitedns-filternet-report-" + time.Now().Format("20060102-150405") + ".html",
		Filters: []wailsruntime.FileFilter{
			{DisplayName: "HTML report (*.html)", Pattern: "*.html"},
			{DisplayName: "All files", Pattern: "*"},
		},
	})
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(path) == "" {
		return "", nil
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return "", err
	}
	return path, nil
}

func (a *App) GetFilterNetSummaryText() (string, error) {
	a.ensureFilterNetInit()
	a.filternetMu.Lock()
	sum := a.filternetState.Summary
	rec := a.filternetState.Recommendation
	a.filternetMu.Unlock()
	if sum == nil || rec == nil {
		return "", fmt.Errorf("no FilterNet summary available")
	}
	return filternetdiag.FormatSummaryText(*sum, *rec), nil
}

func (a *App) preflightFilterNet(ctx context.Context) *filternetdiag.ParsedSummary {
	a.ensureFilterNetInit()
	fp := filternetdiag.ComputeNetworkFingerprint()
	if entry, ok := a.filternetCache.Get(fp, "", time.Now().UTC()); ok {
		sum := entry.Summary
		a.appendRuntimeLog(fmt.Sprintf("FilterNet pre-flight (cache hit): score=%d severity=%s verdict=%s evasion=%s flags=%v",
			sum.Score, sum.Severity, sum.Verdict, sum.Evasion, sum.Flags))
		return &sum
	}
	if a.connectionManager().Snapshot().Phase == sessionmanager.Connected {
		return nil
	}

	a.handleRuntimeState(model.RuntimeConnecting, "Analyzing network (FilterNet)")
	a.appendRuntimeLog("FilterNet pre-flight: probing ISP network (region=ir)")
	outcome, err := filternetdiag.RunScan(ctx, "ir", filternetdiag.ModePreflight, false, nil)
	if err != nil {
		a.appendRuntimeLog("FilterNet pre-flight skipped: " + model.PublicText(err.Error()))
		return nil
	}
	sum := outcome.Summary
	rec := outcome.Recommendation
	a.filternetCache.Put(filternetdiag.CacheEntry{
		Fingerprint: fp,
		Region:      "ir",
		StoredAt:    time.Now().UTC(),
		IsPartial:   true,
		Summary:     sum,
	})
	a.filternetMu.Lock()
	if a.filternetState.Status != "running" {
		a.filternetOutcome = outcome
		a.filternetState = filternetdiag.State{
			Status:         "completed",
			Region:         "ir",
			Mode:           string(filternetdiag.ModePreflight),
			Summary:        &sum,
			Recommendation: &rec,
			CanExportHTML:  outcome.Report != nil,
		}
		out := cloneFilterNetState(a.filternetState)
		a.filternetMu.Unlock()
		a.emit("filternet:state", out)
	} else {
		a.filternetMu.Unlock()
	}
	a.appendRuntimeLog(fmt.Sprintf("FilterNet pre-flight: score=%d severity=%s verdict=%s evasion=%s flags=%v",
		sum.Score, sum.Severity, sum.Verdict, sum.Evasion, sum.Flags))
	return &sum
}

func (a *App) suggestsEmergencyEngine() bool {
	a.filternetMu.Lock()
	defer a.filternetMu.Unlock()
	return a.filternetState.Recommendation != nil && a.filternetState.Recommendation.SuggestEmergencyEngine
}

func (a *App) resetFilterNetState() {
	a.filternetMu.Lock()
	cancel := a.filternetCancel
	a.filternetCancel = nil
	a.filternetRunID++
	a.filternetOutcome = nil
	a.filternetState = filternetdiag.IdleState()
	cache := a.filternetCache
	out := cloneFilterNetState(a.filternetState)
	a.filternetMu.Unlock()
	if cancel != nil {
		cancel()
	}
	if cache != nil {
		cache.Clear()
	}
	a.emit("filternet:state", out)
}

func cloneFilterNetState(st filternetdiag.State) filternetdiag.State {
	if st.Summary != nil {
		s := *st.Summary
		s.Flags = append([]string{}, s.Flags...)
		s.FindingsEN = append([]string{}, s.FindingsEN...)
		s.FindingsFA = append([]string{}, s.FindingsFA...)
		s.WorkingDoH = append([]string{}, s.WorkingDoH...)
		s.WorkingDoT = append([]string{}, s.WorkingDoT...)
		s.WorkingEvasions = append([]string{}, s.WorkingEvasions...)
		s.BlockedEvasions = append([]string{}, s.BlockedEvasions...)
		st.Summary = &s
	}
	if st.Recommendation != nil {
		r := *st.Recommendation
		r.ReasonsEN = append([]string{}, r.ReasonsEN...)
		r.ReasonsFA = append([]string{}, r.ReasonsFA...)
		st.Recommendation = &r
	}
	return st
}
