# ScamShield Java 🛡️

An explainable scam-message analyzer built in pure Java (17+, zero dependencies). Paste a suspicious SMS, WhatsApp or email message and get a risk score with clear reasons — urgency pressure, OTP/password requests, lottery bait, shortened links and lookalike domains.

## Why I built it
Scam messages target students and families every day. My TRACER web project explores scam awareness in the browser; ScamShield brings the same idea to a clean, testable Java core that can power a CLI, Android app or API later.

## Run
```bash
javac -d out $(find src/main/java -name "*.java")
java -cp out com.anwar.scamshield.Main "URGENT! Share your OTP now https://bit.ly/example"
```

## Test
```bash
javac -d out $(find src -name "*.java")
java -cp out com.anwar.scamshield.ScamAnalyzerTest
```

## Design
- `ScamAnalyzer` — pure, deterministic scoring engine returning findings with explanations
- `Main` — tiny CLI wrapper
- No network calls, no data leaves your machine

## Roadmap
- Hindi/Hinglish phrase pack
- Android UI
- REST API with Spring Boot

Built by [Anwar Ali](https://github.com/The-Anwar-Official) — MCA student, Java/Python & Agentic AI developer.
