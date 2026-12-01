import { useState } from "react";
import {
  Check,
  CheckCheck,
  Copy,
  LockKeyhole,
  ScanLine,
  ShieldCheck,
  ShieldAlert,
  ArrowUpRight,
  CircleCheck,
  AlertTriangle,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import { familyWarning, type Analysis, type Range } from "@/lib/scam-engine";

function HighlightedMessage({ text, ranges }: { text: string; ranges: Range[] }) {
  const parts = [];
  let cursor = 0;
  for (const range of ranges) {
    parts.push(<span key={`text-${cursor}`}>{text.slice(cursor, range.start)}</span>);
    parts.push(<mark key={`mark-${range.start}`}>{text.slice(range.start, range.end)}</mark>);
    cursor = range.end;
  }
  parts.push(<span key={`tail-${cursor}`}>{text.slice(cursor)}</span>);
  return <p className="highlighted-message">{parts}</p>;
}

export function ScamResult({ result, message }: { result: Analysis | null; message: string }) {
  const [copyState, setCopyState] = useState<"idle" | "copied" | "blocked">("idle");
  async function copyWarning() {
    if (!result) return;
    try {
      await navigator.clipboard.writeText(familyWarning(result));
      setCopyState("copied");
    } catch {
      setCopyState("blocked");
    }
  }
  return (
    <section
      className={`checker-panel result-panel ${result ? `risk-${result.level}` : ""}`}
      aria-label="Message check result"
      aria-live="polite"
      aria-atomic="true"
    >
      <div className="panel-heading">
        <span className="section-kicker">
          <ScanLine size={16} /> THE VERDICT
        </span>
        <span className={`status-label ${result ? "status-complete" : ""}`}>
          <span className="status-dot" />
          {result ? "Check complete" : "Ready when you are"}
        </span>
      </div>
      {!result ? (
        <>
          <div className="empty-result">
            <div className="scan-art" aria-hidden="true">
              <div className="scan-corner corner-tl" />
              <div className="scan-corner corner-tr" />
              <div className="scan-corner corner-bl" />
              <div className="scan-corner corner-br" />
              <div className="scan-document">
                <span className="document-dot" />
                <span className="document-line line-long" />
                <span className="document-line" />
                <span className="document-highlight" />
                <span className="document-line line-short" />
                <div className="document-shield">
                  <ShieldCheck strokeWidth={1.5} />
                </div>
              </div>
              <div className="scanner-beam" />
            </div>
            <h3>
              A little clarity.
              <br />
              Before you click.
            </h3>
            <p>Your result will appear here.</p>
            <div className="empty-tags">
              <span>Risk score</span>
              <span>Red flags</span>
              <span>Next steps</span>
            </div>
          </div>
          <div className="result-bottom">
            <LockKeyhole size={14} />
            <span>Only you can see what you check.</span>
          </div>
        </>
      ) : (
        <div className="result-content">
          <div className="score-row">
            <div>
              <span className="risk-score">{result.score}</span>
              <span className="score-denominator"> / 100 risk</span>
            </div>
            <div className="verdict-icon">
              {result.score >= 30 ? <ShieldAlert /> : <ShieldCheck />}
            </div>
          </div>
          <div
            className="risk-track"
            role="progressbar"
            aria-label="Scam risk score"
            aria-valuemin={0}
            aria-valuemax={100}
            aria-valuenow={result.score}
          >
            <div className="risk-fill" style={{ width: `${result.score}%` }} />
          </div>
          <h3 className="result-verdict">{result.verdict}</h3>
          <div className="result-subsection">
            <h4>YOUR MESSAGE, UNDER THE LENS</h4>
            <HighlightedMessage text={message} ranges={result.ranges} />
          </div>
          <div className="result-subsection">
            <h4>
              WHY IT WAS FLAGGED <span className="flag-count">{result.flags.length}</span>
            </h4>
            {result.flags.length ? (
              <ul className="flag-list">
                {result.flags.map((flag) => (
                  <li key={flag.id} className={`flag-item severity-${flag.severity}`}>
                    <div className="flag-heading">
                      <strong>{flag.title}</strong>
                      <span className="severity-tag">
                        {flag.severity === "high"
                          ? "High risk"
                          : flag.severity === "mid"
                            ? "Warning sign"
                            : "Minor sign"}
                      </span>
                    </div>
                    <p>{flag.explanation}</p>
                  </li>
                ))}
              </ul>
            ) : (
              <p className="no-flags">
                <CircleCheck size={17} />
                No known scam patterns detected in this message.
              </p>
            )}
          </div>
          <div className="next-steps">
            <h4>
              {result.score >= 30 ? <AlertTriangle size={17} /> : <ShieldCheck size={17} />} What to
              do
            </h4>
            <ul>
              {result.score >= 30 ? (
                <>
                  <li>Do not click, reply, call back or pay.</li>
                  <li>Never share OTPs, PINs or screen access.</li>
                  <li>
                    Block the sender and report at{" "}
                    <a href="https://cybercrime.gov.in" target="_blank" rel="noreferrer">
                      cybercrime.gov.in <ArrowUpRight size={12} />
                    </a>{" "}
                    or call <a href="tel:1930">1930</a>.
                  </li>
                  <li>If you already acted, call your bank now.</li>
                </>
              ) : result.score >= 10 ? (
                <>
                  <li>Verify through the official app or a website you type yourself.</li>
                  <li>Ask a family member for a second opinion.</li>
                </>
              ) : (
                <>
                  <li>No red flags found, but scammers adapt.</li>
                  <li>Never share your OTPs or PINs, even with someone you trust.</li>
                </>
              )}
            </ul>
          </div>
          <Button variant="outline" className="copy-button" onClick={copyWarning}>
            {copyState === "copied" ? <CheckCheck /> : <Copy />}
            {copyState === "copied" ? "Copied" : "Copy warning for family"}
          </Button>
          {copyState === "copied" && (
            <p className="copy-feedback">
              <Check size={14} />
              Ready to share with someone you care about.
            </p>
          )}
          {copyState === "blocked" && (
            <div className="copy-fallback">
              <p>Clipboard is blocked. Select and copy the warning below:</p>
              <textarea
                aria-label="Warning to copy manually"
                readOnly
                value={familyWarning(result)}
                onFocus={(event) => event.currentTarget.select()}
              />
            </div>
          )}
        </div>
      )}
    </section>
  );
}
