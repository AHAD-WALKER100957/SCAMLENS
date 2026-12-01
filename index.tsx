import { createFileRoute } from "@tanstack/react-router";
import { useEffect, useRef, useState } from "react";
import {
  ArrowRight,
  ArrowUpRight,
  ShieldCheck,
  Moon,
  Sun,
  LockKeyhole,
  ScanLine,
  MessageSquareText,
  Phone,
  Flag,
  KeyRound,
  RotateCcw,
  Check,
  Smartphone,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import { Textarea } from "@/components/ui/textarea";
import { ScamResult } from "@/components/scam-result";
import { analyzeMessage, examples, type Analysis } from "@/lib/scam-engine";

export const Route = createFileRoute("/")({
  head: () => ({
    meta: [
      { title: "ScamLens — See the scam before you tap." },
      {
        name: "description",
        content:
          "Privately check suspicious SMS, WhatsApp messages, emails and links for scams. Free, instant, on-device screening for everyday people in India.",
      },
      { property: "og:title", content: "ScamLens — See the scam before you tap." },
      {
        property: "og:description",
        content:
          "Spot scam tricks, understand your risk, and know what to do next. Your messages never leave your device.",
      },
      { property: "og:type", content: "website" },
      { name: "twitter:card", content: "summary_large_image" },
    ],
  }),
  component: Index,
});

function Index() {
  const [dark, setDark] = useState(false);
  const [message, setMessage] = useState("");
  const [checkedMessage, setCheckedMessage] = useState("");
  const [result, setResult] = useState<Analysis | null>(null);
  const [selectedExample, setSelectedExample] = useState<string | null>(null);
  const textareaRef = useRef<HTMLTextAreaElement>(null);
  useEffect(() => {
    document.documentElement.classList.toggle("dark", dark);
    return () => document.documentElement.classList.remove("dark");
  }, [dark]);

  function check(text = message) {
    if (!text.trim()) {
      textareaRef.current?.focus();
      return;
    }
    setCheckedMessage(text);
    setResult(analyzeMessage(text));
  }
  function clear() {
    setMessage("");
    setCheckedMessage("");
    setResult(null);
    setSelectedExample(null);
    textareaRef.current?.focus();
  }
  return (
    <div className="app-shell">
      <header className="site-header page-width">
        <a href="/" className="brand" aria-label="ScamLens home">
          <span className="brand-symbol">
            <ShieldCheck strokeWidth={1.8} />
          </span>
          <span>
            Scam<span className="brand-highlight">Lens</span>
            <span className="brand-period">.</span>
          </span>
        </a>
        <div className="header-right">
          <span className="privacy-badge">
            <span className="privacy-dot" />
            Your messages stay yours
          </span>
          <span className="header-divider" />
          <Button
            variant="ghost"
            size="icon"
            className="theme-toggle"
            aria-label={dark ? "Switch to light mode" : "Switch to dark mode"}
            title={dark ? "Switch to light mode" : "Switch to dark mode"}
            onClick={() => setDark(!dark)}
          >
            {dark ? <Sun /> : <Moon />}
          </Button>
        </div>
      </header>
      <main className="page-width">
        <section className="intro" aria-labelledby="main-title">
          <div className="intro-eyebrow">
            <ShieldCheck size={15} />
            <span>A SECOND OPINION. NOT A SECOND THOUGHT.</span>
          </div>
          <h1 id="main-title">
            See the scam
            <br />
            <span className="headline-highlight">
              before
              <span className="highlight-stroke" />
            </span>{" "}
            you tap<span className="title-period">.</span>
          </h1>
          <p className="intro-description">
            Paste any SMS, WhatsApp forward, email or link. ScamLens highlights the tricks used to
            rush you, tells you how risky it is, and what to do next. Everything runs on your
            device.
          </p>
          <div className="trust-row">
            <span>
              <LockKeyhole />
              100% on-device
            </span>
            <span>
              <Check />
              No login. No uploads.
            </span>
            <span>
              <Smartphone />
              Made for everyday India
            </span>
          </div>
        </section>
        <div className="checker-grid">
          <section className="checker-panel input-panel" aria-labelledby="input-heading">
            <div className="panel-heading">
              <span className="section-kicker">
                <MessageSquareText size={16} /> LET’S TAKE A CLOSER LOOK
              </span>
              <span className="step-number">01 / CHECK</span>
            </div>
            <form
              onSubmit={(event) => {
                event.preventDefault();
                check();
              }}
            >
              <label id="input-heading" htmlFor="suspicious-message">
                Suspicious message or link
              </label>
              <p className="input-caption">Something feel off? Put it under the lens.</p>
              <div className="textarea-wrap">
                <Textarea
                  id="suspicious-message"
                  ref={textareaRef}
                  value={message}
                  placeholder={
                    "Paste the message or link here…\n\n“Dear customer, your account will be blocked…”"
                  }
                  onChange={(event) => {
                    setMessage(event.target.value);
                    setSelectedExample(null);
                  }}
                  spellCheck={false}
                  className="message-input"
                />
                <span className="character-count" aria-hidden="true">
                  {message.length.toLocaleString()} characters
                </span>
              </div>
              <div className="input-actions">
                <Button
                  type="submit"
                  variant="scan"
                  disabled={!message.trim()}
                  className="check-button"
                >
                  <ScanLine />
                  Check this message
                  <ArrowRight className="button-arrow" />
                </Button>
                <Button type="button" variant="ghost" className="clear-button" onClick={clear}>
                  <RotateCcw />
                  Clear
                </Button>
              </div>
            </form>
            <div className="examples-section">
              <p className="examples-label">JUST EXPLORING? TRY AN EXAMPLE</p>
              <div className="example-chips">
                {examples.map((example) => (
                  <Button
                    key={example.name}
                    size="sm"
                    variant="example"
                    aria-pressed={selectedExample === example.name}
                    className={`example-chip ${selectedExample === example.name ? "example-selected" : ""}`}
                    onClick={() => {
                      setMessage(example.message);
                      setSelectedExample(example.name);
                      check(example.message);
                    }}
                  >
                    {example.name === "Safe message" && <ShieldCheck />}
                    {example.name}
                  </Button>
                ))}
              </div>
            </div>
            <div className="input-bottom">
              <LockKeyhole size={14} />
              <p>No messages saved. No data sent. Just a little peace of mind.</p>
            </div>
          </section>
          <ScamResult key={checkedMessage || "empty"} result={result} message={checkedMessage} />
        </div>
        <section className="safety-section" aria-labelledby="safety-title">
          <div className="safety-heading">
            <h2 id="safety-title">A few things worth keeping close.</h2>
            <span>STAY A STEP AHEAD</span>
          </div>
          <div className="help-grid">
            <article className="help-card helpline-card">
              <span className="help-icon">
                <Phone size={21} />
              </span>
              <div>
                <span className="help-kicker">LOST MONEY TO FRAUD?</span>
                <h3>
                  Don’t wait. Call{" "}
                  <a href="tel:1930">
                    1930 <ArrowUpRight size={18} />
                  </a>
                </h3>
                <p>India’s cybercrime helpline. Calling within hours can make a real difference.</p>
              </div>
            </article>
            <article className="help-card">
              <span className="help-icon">
                <Flag size={21} />
              </span>
              <div>
                <span className="help-kicker">MAKE IT COUNT</span>
                <h3>Report it. Protect someone.</h3>
                <p>
                  <a href="https://cybercrime.gov.in" target="_blank" rel="noreferrer">
                    cybercrime.gov.in <ArrowUpRight size={13} />
                  </a>
                  <br />
                  Forward scam SMS to <a href="sms:1909">1909</a>.
                </p>
              </div>
            </article>
            <article className="help-card">
              <span className="help-icon">
                <KeyRound size={21} />
              </span>
              <div>
                <span className="help-kicker">THE GOLDEN RULE</span>
                <h3>Your secrets stay secret.</h3>
                <p>
                  No real bank, police or courier will ever ask for your OTP, UPI PIN or a fee to
                  release money.
                </p>
              </div>
            </article>
          </div>
        </section>
      </main>
      <footer className="site-footer page-width">
        <div className="footer-top">
          <a href="/" className="brand footer-brand">
            <span>
              Scam<span className="brand-highlight">Lens</span>.
            </span>
          </a>
          <span>A little awareness goes a long way.</span>
          <span className="footer-india">
            Built for a safer India{" "}
            <span className="india-stripes" aria-hidden="true">
              <i />
              <i />
              <i />
            </span>
          </span>
        </div>
        <p>
          ScamLens is a screening aid, not a guarantee. When in doubt, call the organisation on the
          number printed on your card or official website.
        </p>
      </footer>
    </div>
  );
}
