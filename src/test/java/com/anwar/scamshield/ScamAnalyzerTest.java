package com.anwar.scamshield;
public final class ScamAnalyzerTest {
    public static void main(String[] args) {
        var a = new ScamAnalyzer();
        assertTrue(a.analyze("Hello, meeting at 5 pm").score()==0,"safe message");
        assertTrue(a.analyze("URGENT! Your bank account blocked. Share OTP, click here https://bit.ly/x!!!").score()>=60,"high risk");
        assertTrue(a.analyze("").verdict().equals("SAFE"),"empty");
        System.out.println("All tests passed");
    }
    private static void assertTrue(boolean ok,String name){ if(!ok) throw new AssertionError(name); }
}
