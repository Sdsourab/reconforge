package com.reconforge.safeguard

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class UrlSafeguardEngineTest {

    @Test
    fun unwrapsFacebookRedirectLinks() {
        val raw = "https://l.facebook.com/l.php?u=https%3A%2F%2Fbkash-bonus.xyz%2Fclaim&h=AT0"
        val (url, from) = UrlSafeguardEngine.unwrapSocialRedirect(raw)
        assertEquals("l.facebook.com", from)
        assertEquals("https://bkash-bonus.xyz/claim", url)

        val result = UrlSafeguardEngine.analyzeOffline(raw)
        assertEquals(Verdict.DANGER, result.verdict)
        assertTrue(result.riskScore >= 45)
    }

    @Test
    fun flagsTyposquattingCredentialsAndPunycode() {
        assertEquals(Verdict.DANGER, UrlSafeguardEngine.analyzeOffline("https://faceb00k.com/login").verdict)
        assertEquals(Verdict.DANGER, UrlSafeguardEngine.analyzeOffline("https://facebook.com@evil-login.top").verdict)
        assertTrue(
            UrlSafeguardEngine.analyzeOffline("https://xn--facebk-5va.com/")
                .reasons.any { it.code == "punycode_homograph" }
        )
    }

    @Test
    fun marksOfficialDomainsSafe() {
        val fb = UrlSafeguardEngine.analyzeOffline("https://www.facebook.com/")
        assertEquals(Verdict.SAFE, fb.verdict)
        assertTrue(fb.isKnownSafeDomain)

        val bkash = UrlSafeguardEngine.analyzeOffline("https://www.bkash.com/")
        assertEquals(Verdict.SAFE, bkash.verdict)
        assertTrue(bkash.isKnownSafeDomain)
    }
}
