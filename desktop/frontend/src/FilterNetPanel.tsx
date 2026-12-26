import { useEffect, useState } from "react";
import { Activity, AlertCircle, CheckCircle2, Copy, Download, ExternalLink, ShieldAlert, Sparkles, Square } from "lucide-react";

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Field, FieldLabel } from "@/components/ui/field";
import { Progress } from "@/components/ui/progress";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Separator } from "@/components/ui/separator";
import { isolateLatin } from "./bidi";
import type { Language, TranslateFn } from "./i18n";
import type { AppState, FilterNetRegion, FilterNetState } from "./types";
import { backend, openExternalUrl } from "./wails";

const filterNetRepoUrl = "https://github.com/v7lthronyx1/filternet";

function severityBadgeClass(severity: string): string {
  switch (severity.toUpperCase()) {
    case "EXTREME":
      return "border-destructive/50 bg-destructive/15 text-destructive";
    case "HIGH":
      return "border-orange-500/50 bg-orange-500/15 text-orange-600 dark:text-orange-400";
    case "MODERATE":
      return "border-amber-500/50 bg-amber-500/15 text-amber-700 dark:text-amber-400";
    default:
      return "border-emerald-500/50 bg-emerald-500/15 text-emerald-700 dark:text-emerald-400";
  }
}

export function FilterNetPanel({
  state,
  vpnConnected,
  language,
  onState,
  onAppState,
  onError,
  onSuccess,
  t,
}: {
  state: FilterNetState;
  vpnConnected: boolean;
  language: Language;
  onState: (next: FilterNetState) => void;
  onAppState: (next: AppState) => void;
  onError: (message: string) => void;
  onSuccess: (message: string) => void;
  t: TranslateFn;
}) {
  const [regions, setRegions] = useState<FilterNetRegion[]>([]);
  const [selectedRegion, setSelectedRegion] = useState<string>(state.region || "ir");
  const [busyAction, setBusyAction] = useState(false);

  useEffect(() => {
    let active = true;
    backend
      .getFilterNetRegions()
      .then((list) => {
        if (active && Array.isArray(list) && list.length > 0) {
          setRegions(list);
        }
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    if (state.region && state.status === "running") {
      setSelectedRegion(state.region);
    }
  }, [state.region, state.status]);

  const running = state.status === "running";
  const summary = state.summary;
  const recommendation = state.recommendation;
  const showVpnWarning = vpnConnected || Boolean(state.vpnActiveWarning || summary?.vpnActiveWarning);

  async function startScan(quick: boolean) {
    try {
      const next = await backend.startFilterNetScan(selectedRegion, quick);
      onState(next);
    } catch (err) {
      onError(String(err));
    }
  }

  async function cancelScan() {
    try {
      const next = await backend.cancelFilterNetScan();
      onState(next);
    } catch (err) {
      onError(String(err));
    }
  }

  async function applyRecommendation() {
    setBusyAction(true);
    try {
      const nextAppState = await backend.applyFilterNetRecommendation();
      onAppState(nextAppState);
      onSuccess(t("filternet.applied"));
    } catch (err) {
      onError(String(err));
    } finally {
      setBusyAction(false);
    }
  }

  async function exportHtml() {
    setBusyAction(true);
    try {
      const path = await backend.exportFilterNetHtml();
      if (path) {
        onSuccess(t("filternet.exported", { path }));
      }
    } catch (err) {
      onError(String(err));
    } finally {
      setBusyAction(false);
    }
  }

  async function copySummary() {
    try {
      const text = await backend.getFilterNetSummaryText();
      await navigator.clipboard.writeText(text);
      onSuccess(t("filternet.copied"));
    } catch (err) {
      onError(String(err));
    }
  }

  const reasons = language === "fa" ? recommendation?.reasonsFa ?? [] : recommendation?.reasonsEn ?? [];
  const headline = language === "fa" ? summary?.headlineFa : summary?.headlineEn;

  return (
    <div className="grid gap-4">
      <Card>
        <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
          <div className="grid gap-1">
            <CardTitle className="flex items-center gap-2 text-lg">
              <Activity className="size-5 text-primary" />
              {t("filternet.title")}
            </CardTitle>
            <CardDescription>{t("filternet.description")}</CardDescription>
          </div>
          <Button
            type="button"
            variant="ghost"
            size="sm"
            className="shrink-0 gap-1.5 text-xs text-muted-foreground"
            onClick={() => openExternalUrl(filterNetRepoUrl)}
          >
            {t("filternet.credit")}
            <ExternalLink className="size-3.5" />
          </Button>
        </CardHeader>
        <CardContent className="grid gap-4">
          {showVpnWarning && (
            <Alert>
              <AlertCircle className="size-4" />
              <AlertDescription>{t("filternet.vpnWarning")}</AlertDescription>
            </Alert>
          )}

          <div className="flex flex-col gap-3 sm:flex-row sm:items-end">
            <Field className="w-full sm:max-w-xs">
              <FieldLabel htmlFor="filternet-region">{t("filternet.region")}</FieldLabel>
              <Select value={selectedRegion} disabled={running} onValueChange={setSelectedRegion}>
                <SelectTrigger id="filternet-region">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent position="popper">
                  {regions.length > 0 ? (
                    regions.map((r) => (
                      <SelectItem key={r.id} value={r.id}>
                        {language === "fa" ? r.labelFa : r.labelEn}
                      </SelectItem>
                    ))
                  ) : (
                    <SelectItem value="ir">{language === "fa" ? "ایران (IR)" : "Iran (IR)"}</SelectItem>
                  )}
                </SelectContent>
              </Select>
            </Field>

            <div className="flex flex-wrap gap-2">
              <Button type="button" disabled={running} onClick={() => void startScan(true)}>
                <Sparkles className="size-4" />
                {t("filternet.quickScan")}
              </Button>
              <Button type="button" variant="outline" disabled={running} onClick={() => void startScan(false)}>
                <Activity className="size-4" />
                {t("filternet.fullScan")}
              </Button>
              {running && (
                <Button type="button" variant="destructive" onClick={() => void cancelScan()}>
                  <Square className="size-4" />
                  {t("filternet.cancel")}
                </Button>
              )}
            </div>
          </div>

          {running && (
            <div className="grid gap-2 rounded-lg border bg-muted/40 p-3">
              <div className="flex items-center justify-between gap-3 text-xs text-muted-foreground">
                <span>{state.progress?.message || state.progress?.phase || "..."}</span>
                <span className="font-mono">{state.progress?.completed ?? 0}%</span>
              </div>
              <Progress value={state.progress?.completed ?? 0} />
            </div>
          )}

          {state.status === "failed" && state.error && (
            <Alert variant="destructive">
              <AlertCircle className="size-4" />
              <AlertDescription>{isolateLatin(state.error)}</AlertDescription>
            </Alert>
          )}

          {!summary && !running && (
            <div className="rounded-lg border border-dashed p-6 text-center text-sm text-muted-foreground">
              {t("filternet.empty")}
            </div>
          )}
        </CardContent>
      </Card>

      {summary && (
        <>
          {recommendation?.suggestEmergencyEngine && (
            <Alert variant="destructive">
              <ShieldAlert className="size-4" />
              <AlertTitle>{t("filternet.severity")}: {summary.severity}</AlertTitle>
              <AlertDescription>{t("filternet.emergencyWarning")}</AlertDescription>
            </Alert>
          )}

          <Card>
            <CardContent className="grid gap-4 pt-6">
              <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
                <MetricTile label={t("filternet.score")} value={`${summary.score}/100`} />
                <div className="grid gap-1 rounded-lg border p-3">
                  <span className="text-xs text-muted-foreground">{t("filternet.severity")}</span>
                  <div className="flex items-center gap-2">
                    <Badge variant="outline" className={severityBadgeClass(summary.severity)}>
                      {summary.severity}
                    </Badge>
                    {summary.cached && <Badge variant="secondary">{t("filternet.cached")}</Badge>}
                  </div>
                </div>
                <MetricTile label={t("filternet.verdict")} value={isolateLatin(summary.verdict)} mono />
                <MetricTile label={t("filternet.evasion")} value={isolateLatin(summary.evasion || "none_needed")} mono />
              </div>

              {headline && (
                <div className="flex items-start gap-2 rounded-lg border bg-muted/30 p-3 text-sm">
                  {summary.isClean ? (
                    <CheckCircle2 className="mt-0.5 size-4 shrink-0 text-emerald-500" />
                  ) : (
                    <AlertCircle className="mt-0.5 size-4 shrink-0 text-amber-500" />
                  )}
                  <span>{headline}</span>
                </div>
              )}

              <Separator />

              <div className="grid gap-2">
                <span className="text-sm font-medium">{t("filternet.flags")}</span>
                {summary.flags.length > 0 ? (
                  <div className="flex flex-wrap gap-1.5" dir="ltr">
                    {summary.flags.map((flag) => (
                      <Badge key={flag} variant="outline" className="font-mono text-xs">
                        {flag}
                      </Badge>
                    ))}
                  </div>
                ) : (
                  <p className="text-sm text-muted-foreground">{t("filternet.noFlags")}</p>
                )}
              </div>

              <Separator />

              <div className="grid gap-2">
                <span className="text-sm font-medium">{t("filternet.probes")}</span>
                <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
                  <ProbeRow
                    label={t("filternet.probe.sni")}
                    bad={summary.sniReset || summary.inlineHttp302}
                    value={summary.sniReset || summary.inlineHttp302 ? t("filternet.status.detected") : t("filternet.status.clean")}
                  />
                  <ProbeRow
                    label={t("filternet.probe.trap")}
                    bad={summary.antiFragTrap}
                    value={summary.antiFragTrap ? t("filternet.status.detected") : t("filternet.status.clean")}
                  />
                  <ProbeRow
                    label={t("filternet.probe.ech")}
                    bad={summary.httpsRrStripped}
                    value={summary.httpsRrStripped ? t("filternet.status.stripped") : t("filternet.status.clean")}
                  />
                  <ProbeRow
                    label={t("filternet.probe.quic")}
                    bad={summary.quicBlocked}
                    value={summary.quicBlocked ? t("filternet.status.blocked") : t("filternet.status.clean")}
                  />
                  <ProbeRow
                    label={t("filternet.probe.dns")}
                    bad={summary.dnsPoisoned}
                    value={summary.dnsPoisoned ? t("filternet.status.poisoned") : t("filternet.status.clean")}
                  />
                  <ProbeRow
                    label={t("filternet.probe.cf")}
                    bad={!summary.cloudflareReachable}
                    value={
                      summary.cloudflareReachable
                        ? `${t("filternet.status.reachable")}${summary.cloudflareHttpCode ? ` (${summary.cloudflareHttpCode})` : ""}`
                        : t("filternet.status.unreachable")
                    }
                  />
                </div>
              </div>

              {(summary.workingDoh.length > 0 || summary.workingDot.length > 0) && (
                <div className="grid gap-2">
                  <span className="text-sm font-medium">{t("filternet.workingDns")}</span>
                  <div className="flex flex-wrap gap-1.5" dir="ltr">
                    {summary.workingDoh.map((u) => (
                      <Badge key={u} variant="secondary" className="font-mono text-xs">{u}</Badge>
                    ))}
                    {summary.workingDot.map((u) => (
                      <Badge key={u} variant="secondary" className="font-mono text-xs">{u}</Badge>
                    ))}
                  </div>
                </div>
              )}

              {summary.hasSpeed && (
                <div className="grid gap-2">
                  <span className="text-sm font-medium">{t("filternet.speed")}</span>
                  <div className="grid gap-2 sm:grid-cols-3">
                    <MetricTile label={t("filternet.speed.domestic")} value={`${summary.speedDomesticMbps.toFixed(2)} Mbps`} mono />
                    <MetricTile label={t("filternet.speed.foreign")} value={`${summary.speedForeignMbps.toFixed(2)} Mbps`} mono />
                    <MetricTile label="Ratio" value={`${summary.speedRatio.toFixed(2)}×`} mono />
                  </div>
                </div>
              )}

              {recommendation && (
                <>
                  <Separator />
                  <div className="grid gap-3">
                    <span className="text-sm font-medium">{t("filternet.recommendations")}</span>
                    {reasons.length > 0 && (
                      <ul className="grid gap-1.5 text-sm text-muted-foreground">
                        {reasons.map((line, i) => (
                          <li key={i}>• {line}</li>
                        ))}
                      </ul>
                    )}
                    <div className="flex flex-wrap gap-2">
                      <Button type="button" disabled={running || busyAction} onClick={() => void applyRecommendation()}>
                        <Sparkles className="size-4" />
                        {t("filternet.apply")}
                      </Button>
                      <Button
                        type="button"
                        variant="outline"
                        disabled={running || busyAction || !state.canExportHtml}
                        onClick={() => void exportHtml()}
                      >
                        <Download className="size-4" />
                        {t("filternet.exportHtml")}
                      </Button>
                      <Button type="button" variant="outline" disabled={running} onClick={() => void copySummary()}>
                        <Copy className="size-4" />
                        {t("filternet.copySummary")}
                      </Button>
                    </div>
                  </div>
                </>
              )}
            </CardContent>
          </Card>
        </>
      )}
    </div>
  );
}

function MetricTile({ label, value, mono = false }: { label: string; value: React.ReactNode; mono?: boolean }) {
  return (
    <div className="grid gap-1 rounded-lg border p-3">
      <span className="text-xs text-muted-foreground">{label}</span>
      <span className={mono ? "break-all font-mono text-xs font-medium" : "text-lg font-semibold"}>{value}</span>
    </div>
  );
}

function ProbeRow({ label, value, bad }: { label: string; value: string; bad: boolean }) {
  return (
    <div className="flex items-center justify-between gap-2 rounded-lg border px-3 py-2 text-sm">
      <span className="text-muted-foreground">{label}</span>
      <Badge variant="outline" className={bad ? severityBadgeClass("HIGH") : severityBadgeClass("LOW")}>
        {value}
      </Badge>
    </div>
  );
}
