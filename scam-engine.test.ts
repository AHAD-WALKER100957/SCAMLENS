import { describe, expect, it } from "vitest";
import { analyzeMessage, examples, mergeRanges, verdictFor, familyWarning } from "./scam-engine";

describe("message rules and exact base weights", () => {
  it.each([
    ["secret", "OTP", 30],
    ["urgent", "final notice", 18],
    ["threat", "digital arrest", 24],
    ["prize", "lottery", 24],
    ["impersonation", "KYC", 20],
    ["payment", "processing fee", 26],
    ["job", "simple tasks", 22],
    ["app-move", "telegram", 10],
    ["apk", "payment.apk", 28],
  ])("%s is detected case-insensitively with its configured weight", (id, text, weight) => {
    expect(analyzeMessage(String(text).toUpperCase()).flags.find((f) => f.id === id)?.weight).toBe(
      weight,
    );
  });
  it("adds three per extra match, at most six", () => {
    expect(analyzeMessage("otp cvv").score).toBe(33);
    expect(analyzeMessage("otp cvv password mpin").score).toBe(36);
  });
});
describe("URL rules", () => {
  it.each([
    ["short", "bit.ly/abc", 18],
    ["ip", "https://192.168.1.1", 30],
    ["lookalike", "https://xn--pple-43d.com", 28],
    ["at", "https://trusted.com@evil.com", 26],
    ["ending", "hello.xyz", 18],
    ["brand", "https://sbi-fake.com", 30],
    ["hyphens", "one-two-three.com", 10],
    ["http", "http://example.com", 8],
    ["levels", "a.b.c.example.com", 10],
  ])("%s uses its specified weight", (id, text, weight) => {
    expect(analyzeMessage(String(text)).flags.find((f) => f.id === id)?.weight).toBe(weight);
  });
  it("trusts official domains and their genuine subdomains, not appended impostors", () => {
    expect(analyzeMessage("https://login.sbi.co.in").flags.some((f) => f.id === "brand")).toBe(
      false,
    );
    expect(analyzeMessage("https://sbi.co.in.evil.com").flags.some((f) => f.id === "brand")).toBe(
      true,
    );
  });
});
describe("scoring and safety", () => {
  it("adds ten for three distinct flags", () => {
    expect(analyzeMessage("lottery telegram final notice").score).toBe(62);
  });
  it("adds ten for secret codes together with urgency", () => {
    expect(analyzeMessage("otp urgent").score).toBe(58);
  });
  it("caps scores at 100", () => {
    expect(analyzeMessage(examples[0]?.message ?? "").score).toBe(100);
  });
  it.each([
    [0, "No obvious scam tricks found"],
    [9, "No obvious scam tricks found"],
    [10, "Some warning signs"],
    [29, "Some warning signs"],
    [30, "Suspicious: do not engage"],
    [59, "Suspicious: do not engage"],
    [60, "Very likely a scam"],
  ])("verdict at %i", (score, verdict) => {
    expect(verdictFor(Number(score))).toBe(verdict);
  });
  it("safe example has no flags", () => {
    expect(analyzeMessage(examples[4]?.message ?? "").score).toBe(0);
  });
  it("merges overlapping ranges without interpreting markup", () => {
    expect(
      mergeRanges([
        { start: 0, end: 5 },
        { start: 3, end: 8 },
        { start: 10, end: 12 },
      ]),
    ).toEqual([
      { start: 0, end: 8 },
      { start: 10, end: 12 },
    ]);
    expect(analyzeMessage('<script>alert("hi")</script>').score).toBe(0);
  });
  it("family warning includes the actual score and helpline", () => {
    expect(familyWarning(analyzeMessage("lottery"))).toContain(
      "(24/100). Tricks found: Promises a prize, refund or easy money. Do not click or share OTP/PIN. Report: 1930.",
    );
  });
});
