package output

import (
	"bytes"
	"fmt"
	"html/template"

	"github.com/alephnull-sh/paperlock/internal/domain"
)

var htmlReportTmpl = template.Must(template.New("report").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>paperlock · Cross-Plane OIDC Verification Report</title>
<style>
  :root {
    --bg: #0b0e14;
    --panel: #131822;
    --border: #232b3a;
    --text: #e6edf3;
    --muted: #8b949e;
    --crit: #f85149;
    --high: #f0883e;
    --med: #d29922;
    --low: #58a6ff;
    --ok: #3fb950;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    padding: 32px 24px;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    background: var(--bg);
    color: var(--text);
    line-height: 1.5;
  }
  .container { max-width: 1080px; margin: 0 auto; }
  header {
    display: flex;
    justify-content: space-between;
    align-items: baseline;
    border-bottom: 1px solid var(--border);
    padding-bottom: 16px;
    margin-bottom: 24px;
    flex-wrap: wrap;
    gap: 8px;
  }
  h1 { font-size: 20px; margin: 0; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
  .meta { color: var(--muted); font-size: 13px; }
  .grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
    gap: 12px;
    margin-bottom: 28px;
  }
  .stat {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 14px 16px;
  }
  .stat .num { font-size: 26px; font-weight: 700; font-family: ui-monospace, monospace; }
  .stat .lbl { font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.04em; }
  .filters { display: flex; gap: 8px; margin-bottom: 20px; flex-wrap: wrap; }
  .btn {
    background: var(--panel);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 6px 12px;
    font-size: 13px;
    cursor: pointer;
  }
  .btn.active { border-color: var(--low); background: #182334; }
  .card {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 16px 20px;
    margin-bottom: 14px;
  }
  .card-head {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 12px;
    flex-wrap: wrap;
    margin-bottom: 10px;
  }
  .id-title { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 14px; font-weight: 600; word-break: break-all; }
  .badge {
    display: inline-block;
    padding: 2px 8px;
    border-radius: 999px;
    font-size: 11px;
    font-weight: 600;
    font-family: ui-monospace, monospace;
    border: 1px solid var(--border);
  }
  .sev-critical { color: var(--crit); border-color: var(--crit); }
  .sev-high { color: var(--high); border-color: var(--high); }
  .sev-medium { color: var(--med); border-color: var(--med); }
  .sev-low, .sev-info { color: var(--low); border-color: var(--low); }
  .cls-verified { color: var(--ok); border-color: var(--ok); }
  .finding {
    border-top: 1px solid var(--border);
    padding-top: 12px;
    margin-top: 12px;
    font-size: 14px;
  }
  .mono-box {
    background: #090c10;
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 8px 12px;
    margin-top: 8px;
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    font-size: 12px;
    color: #a5d6ff;
    overflow-x: auto;
  }
  .fix { color: var(--muted); font-size: 13px; margin-top: 6px; }
</style>
</head>
<body>
<div class="container">
  <header>
    <h1>paperlock · cross-plane oidc report</h1>
    <div class="meta">Generated {{.GeneratedAtUTC}} · Schema {{.Report.SchemaVersion}} · Exit {{.Report.ExitCode}}</div>
  </header>

  <div class="grid">
    <div class="stat"><div class="num">{{.Report.Summary.TotalIdentities}}</div><div class="lbl">Identities</div></div>
    <div class="stat"><div class="num" style="color:var(--crit)">{{.Report.Summary.PaperLockCount}}</div><div class="lbl">Paper Locks</div></div>
    <div class="stat"><div class="num" style="color:var(--crit)">{{.Report.Summary.ForeignTrustCount}}</div><div class="lbl">Foreign Trusts</div></div>
    <div class="stat"><div class="num" style="color:var(--high)">{{.Report.Summary.ExposedBroadCount}}</div><div class="lbl">Exposed Broad</div></div>
    <div class="stat"><div class="num" style="color:var(--low)">{{.Report.Summary.BenignBroadCount}}</div><div class="lbl">Benign Broad</div></div>
    <div class="stat"><div class="num" style="color:var(--med)">{{.Report.Summary.UnverifiedCount}}</div><div class="lbl">Unverified</div></div>
    <div class="stat"><div class="num" style="color:var(--ok)">{{.Report.Summary.VerifiedIdentities}}</div><div class="lbl">Verified Gates</div></div>
  </div>

  <div class="filters">
    <button class="btn active" onclick="filterCards('all', this)">All ({{len .Report.Results}})</button>
    <button class="btn" onclick="filterCards('gated', this)">Gated Only ({{.Report.Summary.GatedFindingsCount}})</button>
    <button class="btn" onclick="filterCards('paper-lock', this)">Paper Locks</button>
    <button class="btn" onclick="filterCards('broad-trust', this)">Broad Trusts</button>
    <button class="btn" onclick="filterCards('unverified', this)">Unverified</button>
    <button class="btn" onclick="filterCards('verified', this)">Verified</button>
  </div>

  {{range .Report.Results}}
  <div class="card" data-class="{{.WorstClass}}" data-gated="{{.Gated}}">
    <div class="card-head">
      <div class="id-title">{{.Identity.Provider}} · {{.Identity.ID}}</div>
      <div>
        <span class="badge {{if eq .WorstClass "verified"}}cls-verified{{else}}sev-high{{end}}">{{.WorstClass}}</span>
        <span class="badge">{{.WorstTier}}</span>
      </div>
    </div>
    {{range .Findings}}
    <div class="finding">
      <div>
        <span class="badge sev-{{.Severity}}">{{.Severity}}</span>
        <span class="badge">{{.Class}}</span>
        <span class="badge">{{.Defect}}</span>
        {{if .TargetRepo}}<span class="meta"> · {{.TargetRepo}}{{if .TargetScope}} ({{.TargetScope}}){{end}}</span>{{end}}
      </div>
      {{if .SourceLocation}}<div class="meta" style="margin-top:4px">Source: {{.SourceLocation}}</div>{{end}}
      <div style="margin-top:6px">{{.Summary}}</div>
      {{if .Witness}}
      <div class="mono-box">Witness ({{.Witness.Persona}}) · sub: {{.Witness.Subject}}{{if .Witness.Audience}} · aud: {{.Witness.Audience}}{{end}}</div>
      {{end}}
      {{if .Remediation}}<div class="fix">Fix: {{.Remediation}}</div>{{end}}
    </div>
    {{end}}
  </div>
  {{end}}
</div>
<script>
function filterCards(mode, btn) {
  document.querySelectorAll('.filters .btn').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  document.querySelectorAll('.card').forEach(c => {
    if (mode === 'all') { c.style.display = ''; return; }
    if (mode === 'gated') { c.style.display = c.dataset.gated === 'true' ? '' : 'none'; return; }
    c.style.display = c.dataset.class === mode ? '' : 'none';
  });
}
</script>
</body>
</html>
`))

// MarshalHTML renders a self-contained, XSS-safe static HTML report.
func MarshalHTML(rep *domain.Report) ([]byte, error) {
	if rep == nil {
		rep = &domain.Report{SchemaVersion: domain.ReportSchemaV1}
	}
	var buf bytes.Buffer
	err := htmlReportTmpl.Execute(&buf, struct {
		Report         *domain.Report
		GeneratedAtUTC string
	}{
		Report:         rep,
		GeneratedAtUTC: rep.GeneratedAt.UTC().Format("02 Jan 2006, 15:04 UTC"),
	})
	if err != nil {
		return nil, fmt.Errorf("render html report: %w", err)
	}
	return buf.Bytes(), nil
}
