package com.anwar.scamshield;
import java.util.Scanner;
public final class Main {
    public static void main(String[] args) {
        String message = args.length>0 ? String.join(" ",args) : new Scanner(System.in).nextLine();
        var result = new ScamAnalyzer().analyze(message);
        System.out.println("Score: "+result.score()+"/100");
        System.out.println("Verdict: "+result.verdict());
        result.findings().forEach(f->System.out.println("- ["+f.points()+"] "+f.explanation()));
        if (result.findings().isEmpty()) System.out.println("- No known scam signals found. Still verify independently.");
    }
}
