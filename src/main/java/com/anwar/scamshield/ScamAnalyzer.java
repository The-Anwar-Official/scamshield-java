package com.anwar.scamshield;
import java.util.*;
import java.util.regex.*;
/** Explainable scam-message analyzer. No network, no dependencies. */
public final class ScamAnalyzer {
    public record Finding(String signal, int points, String explanation) {}
    public record Result(int score, String verdict, List<Finding> findings) {}
    private static final Map<String,Integer> PHRASES = Map.ofEntries(
        Map.entry("urgent",15), Map.entry("act now",20), Map.entry("otp",25),
        Map.entry("password",25), Map.entry("bank account blocked",30),
        Map.entry("kyc",15), Map.entry("lottery",25), Map.entry("you won",25),
        Map.entry("free money",25), Map.entry("gift card",20),
        Map.entry("verify immediately",25), Map.entry("click here",15),
        Map.entry("limited time",15), Map.entry("processing fee",20),
        Map.entry("send money",25), Map.entry("crypto doubling",30));
    private static final Pattern URL = Pattern.compile("https?://([^\\s/]+)", Pattern.CASE_INSENSITIVE);
    private static final Set<String> SHORTENERS = Set.of("bit.ly","tinyurl.com","t.co","cutt.ly","rb.gy");
    public Result analyze(String message) {
        if (message == null || message.isBlank()) return new Result(0,"SAFE",List.of());
        String text = message.toLowerCase(Locale.ROOT);
        List<Finding> findings = new ArrayList<>();
        PHRASES.forEach((phrase,points)->{
            if (text.contains(phrase)) findings.add(new Finding(phrase,points,"Suspicious phrase: '"+phrase+"'"));
        });
        Matcher m = URL.matcher(message);
        while (m.find()) {
            String host = m.group(1).toLowerCase(Locale.ROOT).replaceFirst("^www\\.","");
            if (SHORTENERS.contains(host)) findings.add(new Finding("shortened-url",20,"Shortened link hides destination: "+host));
            if (host.matches(".*\\d{1,3}\\.\\d{1,3}.*")) findings.add(new Finding("ip-url",25,"Link uses a raw IP-like host: "+host));
            if (host.chars().filter(ch->ch=='-').count()>=3) findings.add(new Finding("lookalike-domain",15,"Many hyphens in domain: "+host));
        }
        long excl = message.chars().filter(ch->ch=='!').count();
        if (excl>=3) findings.add(new Finding("pressure-punctuation",10,"Excessive exclamation marks create pressure"));
        int score = Math.min(100, findings.stream().mapToInt(Finding::points).sum());
        String verdict = score>=60?"HIGH RISK":score>=30?"SUSPICIOUS":score>0?"LOW RISK":"SAFE";
        return new Result(score,verdict,List.copyOf(findings));
    }
}
