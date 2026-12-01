/** Pure, offline screening: message contents never leave the browser. */
export type Severity = "high" | "mid" | "low";
export type Range = { start: number; end: number };
export type Flag = {
  id: string;
  severity: Severity;
  weight: number;
  title: string;
  explanation: string;
};
type Rule = Flag & { pattern: RegExp };

export const messageRules: Rule[] = [
  {
    id: "secret",
    severity: "high",
    weight: 30,
    title: "Asks for a secret code or PIN",
    explanation: "Banks and UPI apps never ask you to share secret codes, PINs or card details.",
    pattern:
      /\b(?:otp|one[- ]time password|upi pin|mpin|cvv|password|card number|expiry date|aadhaar number|pan number|share the code)\b/gi,
  },
  {
    id: "urgent",
    severity: "mid",
    weight: 18,
    title: "Creates panic or a deadline",
    explanation: "A rushed deadline can stop you from checking whether a message is real.",
    pattern:
      /\b(?:urgent|immediately|right now|act now|today only|within \d+ (?:hours?|minutes?)|last chance|expires today|final notice|will be (?:blocked|suspended|closed|deactivated))\b/gi,
  },
  {
    id: "threat",
    severity: "high",
    weight: 24,
    title: "Threatens arrest, blocking or legal action",
    explanation: "Scammers use threats of arrest or blocked accounts to frighten you into acting.",
    pattern:
      /\b(?:digital arrest|arrest warrant|legal action|police case|cbi|narcotics|customs seized|money laundering|account (?:blocked|frozen)|sim will be blocked)\b/gi,
  },
  {
    id: "prize",
    severity: "high",
    weight: 24,
    title: "Promises a prize, refund or easy money",
    explanation:
      "Unexpected prizes and refunds often hide a request for money or personal details.",
    pattern:
      /\b(?:you have won|lottery|lucky draw|kbc|cashback|reward points|refund (?:pending|approved)|claim your prize|free (?:iphone|recharge)|congratulations)\b/gi,
  },
  {
    id: "impersonation",
    severity: "mid",
    weight: 20,
    title: "Pretends to be a bank, government or courier",
    explanation: "A familiar organisation’s name is easy to copy and is not proof of identity.",
    pattern:
      /\b(?:kyc|rbi|sbi|hdfc|icici|axis bank|paytm|phonepe|google pay|income tax|e-challan|electricity bill|fedex|dhl|india post|parcel|courier|trai|aadhaar update)\b/gi,
  },
  {
    id: "payment",
    severity: "high",
    weight: 26,
    title: "Asks you to pay to receive money",
    explanation:
      "You do not need to pay a fee, scan a QR code or approve a request to receive money.",
    pattern:
      /(?:\b(?:scan qr to receive|collect request|approve the request|registration fee|processing fee|security deposit|advance payment)\b|\bsend\s*(?:rs\.?|₹)\s*[\d,]+)/gi,
  },
  {
    id: "job",
    severity: "mid",
    weight: 22,
    title: "Too-good-to-be-true job offer",
    explanation: "Easy-money tasks and upfront deposits are common traps in fake job offers.",
    pattern:
      /(?:\b(?:work from home|part-time job|like and earn|simple tasks|no experience needed|daily payout|join our (?:telegram|whatsapp) group)\b|\bearn\s*₹\s*[\d,]+\s*per day)/gi,
  },
  {
    id: "app-move",
    severity: "low",
    weight: 10,
    title: "Moves you to another app",
    explanation: "Moving to a private chat can make the sender harder to trace or report.",
    pattern: /\b(?:telegram|wa\.me|whatsapp me|message me on)\b/gi,
  },
  {
    id: "apk",
    severity: "high",
    weight: 28,
    title: "Asks you to install an app file",
    explanation:
      "An unknown app file can steal messages, banking details or access to your device.",
    pattern: /(?:[^\s]+\.apk\b|\b(?:install|download) this app from this link\b)/gi,
  },
];

const officialDomains: Record<string, string[]> = {
  sbi: ["sbi.co.in", "onlinesbi.sbi", "bank.sbi"],
  hdfc: ["hdfcbank.com", "hdfc.com"],
  icici: ["icicibank.com"],
  axis: ["axisbank.com"],
  paytm: ["paytm.com"],
  phonepe: ["phonepe.com"],
  gpay: ["pay.google.com", "google.com"],
  amazon: ["amazon.in", "amazon.com"],
  flipkart: ["flipkart.com"],
  netflix: ["netflix.com"],
  jio: ["jio.com"],
  airtel: ["airtel.in", "airtel.com"],
  irctc: ["irctc.co.in", "irctc.com"],
  incometax: ["incometax.gov.in", "incometaxindia.gov.in"],
  uidai: ["uidai.gov.in"],
  epfo: ["epfindia.gov.in", "epfindia.nic.in"],
};
const shorteners = new Set([
  "bit.ly",
  "tinyurl.com",
  "t.co",
  "goo.gl",
  "is.gd",
  "cutt.ly",
  "rb.gy",
  "shorturl.at",
]);

/** Merge ranges before rendering them as React text nodes (never HTML). */
export function mergeRanges(ranges: Range[]): Range[] {
  const merged: Range[] = [];
  for (const range of [...ranges].sort((a, b) => a.start - b.start)) {
    const last = merged.at(-1);
    if (last && range.start <= last.end) last.end = Math.max(last.end, range.end);
    else merged.push({ ...range });
  }
  return merged;
}

export function verdictFor(score: number): string {
  if (score >= 60) return "Very likely a scam";
  if (score >= 30) return "Suspicious: do not engage";
  if (score >= 10) return "Some warning signs";
  return "No obvious scam tricks found";
}
export function riskLevel(score: number): "high" | "warning" | "minor" | "safe" {
  return score >= 60 ? "high" : score >= 30 ? "warning" : score >= 10 ? "minor" : "safe";
}

export function analyzeMessage(text: string) {
  const flags: Flag[] = [];
  const ranges: Range[] = [];
  for (const { pattern, ...rule } of messageRules) {
    const matches = [...text.matchAll(new RegExp(pattern.source, "gi"))];
    if (!matches.length) continue;
    flags.push({ ...rule, weight: rule.weight + Math.min(6, (matches.length - 1) * 3) });
    for (const match of matches)
      ranges.push({ start: match.index, end: match.index + match[0].length });
  }

  // Support schemes, bare domains, unicode names and IPv4 hosts. URL parses the real hostname.
  const urlPattern =
    /(?:https?:\/\/|www\.)[^\s<>"']+|\b(?:[a-z0-9\u0080-\uffff][a-z0-9\u0080-\uffff-]*\.)+[a-z\u0080-\uffff]{2,}(?::\d+)?(?:\/[^\s<>"']*)?|\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?(?:\/[^\s<>"']*)?/gi;
  const linkCounts = new Map<string, number>();
  for (const match of text.matchAll(urlPattern)) {
    const raw = match[0].replace(/[.,;!?\)\]}]+$/, "");
    let url: URL;
    try {
      url = new URL(/^https?:\/\//i.test(raw) ? raw : `https://${raw}`);
    } catch {
      continue;
    }
    const host = url.hostname.toLowerCase();
    const add = (
      id: string,
      severity: Severity,
      weight: number,
      title: string,
      explanation: string,
    ) => {
      const count = (linkCounts.get(id) ?? 0) + 1;
      linkCounts.set(id, count);
      const existing = flags.find((f) => f.id === id);
      if (existing) existing.weight = weight + Math.min(6, (count - 1) * 3);
      else flags.push({ id, severity, weight, title, explanation });
      ranges.push({ start: match.index, end: match.index + raw.length });
    };
    if (shorteners.has(host))
      add(
        "short",
        "mid",
        18,
        "Shortened link hides the destination",
        "A short link hides the real website, so you cannot tell where it will take you.",
      );
    if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(host) || host.startsWith("["))
      add(
        "ip",
        "high",
        30,
        "Link uses a raw IP address",
        "A numeric address instead of an organisation’s domain is a strong warning sign.",
      );
    if (host.includes("xn--"))
      add(
        "lookalike",
        "high",
        28,
        "Look-alike characters in the address",
        "This address uses encoded characters that can imitate a trusted website.",
      );
    if (raw.includes("@"))
      add(
        "at",
        "high",
        26,
        "Link hides its real address",
        "Text before the @ symbol is not the website you are visiting.",
      );
    if (/\.(?:xyz|top|click|vip|loan|work|buzz|icu|cfd|sbs|monster|rest|tk|ml|cf|gq)$/.test(host))
      add(
        "ending",
        "mid",
        18,
        "Unusual, frequently abused domain ending",
        "This domain ending is commonly used for disposable scam websites; verify it independently.",
      );
    const fakeBrand = Object.entries(officialDomains).some(
      ([brand, domains]) =>
        host.includes(brand) &&
        !domains.some((domain) => host === domain || host.endsWith(`.${domain}`)),
    );
    if (fakeBrand)
      add(
        "brand",
        "high",
        30,
        "Brand name on an unofficial domain",
        "The address contains a familiar brand name but is not one of its official domains.",
      );
    if ((host.match(/-/g) ?? []).length >= 2)
      add(
        "hyphens",
        "low",
        10,
        "Many hyphens in the domain",
        "Extra hyphens can disguise an address made to look like a trusted service.",
      );
    if (url.protocol === "http:")
      add(
        "http",
        "low",
        8,
        "Link is not encrypted",
        "An HTTP link does not protect data in transit; HTTPS alone is not proof a site is safe either.",
      );
    if (host.split(".").length > 4)
      add(
        "levels",
        "low",
        10,
        "Overly complicated web address",
        "Many address levels can hide the actual domain behind familiar-looking words.",
      );
  }
  let score = flags.reduce((total, flag) => total + flag.weight, 0);
  if (flags.length >= 3) score += 10;
  if (
    /\b(?:otp|pin|cvv)\b/i.test(text) &&
    /\b(?:urgent|urgency|immediately|right now|act now|blocked|within)\b/i.test(text)
  )
    score += 10;
  score = Math.min(100, score);
  return {
    score,
    flags,
    ranges: mergeRanges(ranges),
    verdict: verdictFor(score),
    level: riskLevel(score),
  };
}
export type Analysis = ReturnType<typeof analyzeMessage>;

export const examples = [
  {
    name: "Fake bank KYC",
    message:
      "Dear customer, your SBI account will be blocked today. Update KYC immediately at http://sbi-kyc-update.xyz and share the OTP you receive.",
  },
  {
    name: "Digital arrest",
    message:
      "This is CBI. A parcel in your name contains drugs. An arrest warrant is issued. Stay on video call and pay ₹40,000 now to avoid legal action.",
  },
  {
    name: "Task job",
    message:
      "Work from home! Earn ₹5000 per day by liking videos. No experience needed. Join our Telegram group: bit.ly/3xYzAbc",
  },
  {
    name: "Lucky prize",
    message:
      "Congratulations! You have won a lucky draw of ₹25 lakh. Pay a small registration fee to claim your prize.",
  },
  { name: "Safe message", message: "Hi, dinner at 8 tonight? I booked the table near the window." },
];

export function familyWarning(result: Analysis): string {
  return `⚠️ ScamLens check: ${result.verdict} (${result.score}/100). Tricks found: ${result.flags.map((f) => f.title).join(", ") || "None detected"}. Do not click or share OTP/PIN. Report: 1930.`;
}
