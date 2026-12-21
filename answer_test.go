package apxchallenge

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/stretchr/testify/require"
)

const plainErrorBody = `{"error":"challenge_required","retry_after":30}`

// wantVary is written out, not taken from challengeVary, so a shortened
// production value fails.
const wantVary = "Accept, Sec-Fetch-Mode, Sec-Fetch-Dest, Sec-Fetch-Site, Sec-Purpose, Purpose, X-Requested-With"

// trackingNext fails the test's assertions if the challenge handler ever
// forwards: a challenged request must never reach the origin.
func trackingNext(called *bool) caddyhttp.Handler {
	return caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		*called = true
		w.WriteHeader(200)
		_, _ = io.WriteString(w, "UPSTREAM")
		return nil
	})
}

func answerVars(r *http.Request) map[string]any {
	out := map[string]any{}
	for _, k := range []string{answerVarKey, answerReasonVarKey, fetchModeVarKey, fetchDestVarKey, fetchSiteVarKey, prefetchVarKey} {
		out[k] = caddyhttp.GetVar(r.Context(), k)
	}
	return out
}

func challengeReq(method string, hdr map[string]string) *http.Request {
	r := httptest.NewRequest(method, "/app/page?x=1", nil)
	r.RemoteAddr = "203.0.113.5:443"
	r.Header.Set("User-Agent", "Mozilla/5.0")
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	return withVars(r)
}

// Every answer the challenge route can give, by reason. forged marks rows
// whose headers no browser sends for that request: they must still get only
// a denial.
var answerCases = []struct {
	name   string
	method string
	hdr    map[string]string
	forged bool
	answer string
	reason string
}{
	// plain error: the two rules that predate the reason
	{"cross-site fetch", "GET", map[string]string{"Accept": "*/*", "Sec-Fetch-Mode": "cors", "Sec-Fetch-Dest": "empty", "Sec-Fetch-Site": "cross-site"}, false, answerPlainError, answerReasonFetchDestNonDocument},
	{"cross-site image", "GET", map[string]string{"Accept": "image/avif,*/*", "Sec-Fetch-Mode": "no-cors", "Sec-Fetch-Dest": "image", "Sec-Fetch-Site": "cross-site"}, false, answerPlainError, answerReasonFetchDestNonDocument},
	{"same-origin no-cors script", "GET", map[string]string{"Accept": "*/*", "Sec-Fetch-Mode": "no-cors", "Sec-Fetch-Dest": "script", "Sec-Fetch-Site": "same-origin"}, false, answerPlainError, answerReasonFetchDestNonDocument},
	{"json client without fetch metadata", "GET", map[string]string{"Accept": "application/json"}, false, answerPlainError, answerReasonAcceptNotHTML},
	// plain error: the newer rules
	{"prefetch of a document", "GET", map[string]string{"Accept": "text/html", "Sec-Purpose": "prefetch", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document", "Sec-Fetch-Site": "none"}, false, answerPlainError, answerReasonPrefetch},
	{"prerendered document keeps the page", "GET", map[string]string{"Accept": "text/html", "Sec-Purpose": "prefetch;prerender", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document", "Sec-Fetch-Site": "same-origin"}, false, answerPage, answerReasonPrerender},
	{"iframe inside a prerendered page keeps the page", "GET", map[string]string{"Accept": "text/html", "Sec-Purpose": "prefetch;prerender", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "iframe", "Sec-Fetch-Site": "same-origin"}, false, answerPage, answerReasonPrerender},
	{"XHR-marked iframe inside a prerendered page keeps the page", "GET", map[string]string{"Accept": "text/html", "Sec-Purpose": "prefetch;prerender", "X-Requested-With": "XMLHttpRequest", "Sec-Fetch-Dest": "iframe", "Sec-Fetch-Site": "same-origin"}, false, answerPage, answerReasonPrerender},
	{"same-origin worker inside a prerendered page keeps the page", "GET", map[string]string{"Accept": "*/*", "Sec-Purpose": "prefetch;prerender", "Sec-Fetch-Mode": "same-origin", "Sec-Fetch-Dest": "worker", "Sec-Fetch-Site": "same-origin"}, true, answerPage, answerReasonPrerender},
	{"cross-site fetch inside a prerendered page keeps the older rule", "GET", map[string]string{"Accept": "*/*", "Sec-Purpose": "prefetch;prerender", "Sec-Fetch-Mode": "cors", "Sec-Fetch-Dest": "empty", "Sec-Fetch-Site": "cross-site"}, false, answerPlainError, answerReasonFetchDestNonDocument},
	{"legacy Purpose prefetch", "GET", map[string]string{"Accept": "text/html", "Purpose": "Prefetch"}, false, answerPlainError, answerReasonPrefetch},
	{"prerender without prefetch keeps the page", "GET", map[string]string{"Accept": "text/html", "Sec-Purpose": "prerender", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document", "Sec-Fetch-Site": "same-origin"}, false, answerPage, answerReasonPrerender},
	{"legacy Purpose prerender keeps the page", "GET", map[string]string{"Accept": "text/html", "Purpose": "PRERENDER"}, false, answerPage, answerReasonPrerender},
	{"prerendered iframe with an upper-case HTML Accept keeps the page", "GET", map[string]string{"Accept": "Text/HTML", "Sec-Purpose": "prefetch;prerender", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "iframe", "Sec-Fetch-Site": "same-origin"}, false, answerPage, answerReasonPrerender},
	{"iframe with an upper-case HTML Accept keeps the page", "GET", map[string]string{"Accept": "TEXT/HTML", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "iframe", "Sec-Fetch-Site": "same-origin"}, false, answerPage, answerReasonNavigateNested},
	{"pure prefetch of a same-origin iframe", "GET", map[string]string{"Accept": "text/html", "Sec-Purpose": "prefetch", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "iframe", "Sec-Fetch-Site": "same-origin"}, false, answerPlainError, answerReasonPrefetch},
	{"forged prefetch on a navigation", "GET", map[string]string{"Accept": "text/html", "Sec-Purpose": "x-prefetch-y", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"}, true, answerPlainError, answerReasonPrefetch},
	{"jQuery XHR asking for html", "GET", map[string]string{"Accept": "text/html, */*; q=0.01", "X-Requested-With": "XMLHttpRequest"}, false, answerPlainError, answerReasonScriptMarked},
	{"XHR marker any case", "POST", map[string]string{"Accept": "*/*", "X-Requested-With": "xmlhttprequest", "Sec-Fetch-Mode": "same-origin", "Sec-Fetch-Site": "same-origin"}, false, answerPlainError, answerReasonScriptMarked},
	{"same-origin fetch for html (htmx)", "GET", map[string]string{"Accept": "text/html", "Sec-Fetch-Mode": "same-origin", "Sec-Fetch-Dest": "empty", "Sec-Fetch-Site": "same-origin"}, false, answerPlainError, answerReasonScriptMarked},
	{"style without a mode", "GET", map[string]string{"Accept": "text/css,*/*", "Sec-Fetch-Dest": "style"}, false, answerPlainError, answerReasonScriptMarked},
	{"font", "GET", map[string]string{"Accept": "*/*", "Sec-Fetch-Dest": "font"}, false, answerPlainError, answerReasonScriptMarked},
	{"image dest with a navigate mode keeps the page", "GET", map[string]string{"Accept": "text/html", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "image", "Sec-Fetch-Site": "none"}, true, answerPage, answerReasonNavigateNested},
	{"XHR marker added to a navigation keeps the page", "GET", map[string]string{"Accept": "text/html", "X-Requested-With": "XMLHttpRequest", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document", "Sec-Fetch-Site": "none"}, false, answerPage, answerReasonNavigateDocument},
	{"XHR marker on a document dest without a mode keeps the page", "GET", map[string]string{"Accept": "text/html", "X-Requested-With": "XMLHttpRequest", "Sec-Fetch-Dest": "document"}, false, answerPage, answerReasonNavigateDocument},
	{"XHR marker on a same-origin iframe keeps the page", "GET", map[string]string{"Accept": "text/html", "X-Requested-With": "XMLHttpRequest", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "iframe", "Sec-Fetch-Site": "same-origin"}, false, answerPage, answerReasonNavigateNested},
	{"XHR marker on an iframe dest without a mode keeps the page", "GET", map[string]string{"Accept": "text/html", "X-Requested-With": "XMLHttpRequest", "Sec-Fetch-Dest": "iframe", "Sec-Fetch-Site": "same-origin"}, false, answerPage, answerReasonNavigateNested},
	{"same-origin worker", "GET", map[string]string{"Accept": "*/*", "Sec-Fetch-Mode": "same-origin", "Sec-Fetch-Dest": "worker", "Sec-Fetch-Site": "same-origin"}, false, answerPlainError, answerReasonSameSite},
	{"same-site manifest without a mode", "GET", map[string]string{"Accept": "*/*", "Sec-Fetch-Dest": "manifest", "Sec-Fetch-Site": "same-site"}, true, answerPlainError, answerReasonSameSite},
	// page
	{"top-level navigation", "GET", map[string]string{"Accept": "text/html,application/xhtml+xml", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document", "Sec-Fetch-Site": "none", "Sec-Fetch-User": "?1"}, false, answerPage, answerReasonNavigateDocument},
	{"same-origin link click", "GET", map[string]string{"Accept": "text/html", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document", "Sec-Fetch-Site": "same-origin"}, false, answerPage, answerReasonNavigateDocument},
	{"navigation without a dest", "GET", map[string]string{"Accept": "*/*", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Site": "cross-site"}, false, answerPage, answerReasonNavigateDocument},
	{"same-origin iframe keeps the page", "GET", map[string]string{"Accept": "text/html", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "iframe", "Sec-Fetch-Site": "same-origin"}, false, answerPage, answerReasonNavigateNested},
	{"same-origin iframe without a mode", "GET", map[string]string{"Accept": "text/html", "Sec-Fetch-Dest": "iframe", "Sec-Fetch-Site": "same-origin"}, false, answerPage, answerReasonNavigateNested},
	{"same-site frame with an odd mode", "GET", map[string]string{"Accept": "*/*", "Sec-Fetch-Mode": "same-origin", "Sec-Fetch-Dest": "frame", "Sec-Fetch-Site": "same-site"}, true, answerPage, answerReasonNavigateNested},
	{"same-origin embed navigation", "GET", map[string]string{"Accept": "*/*", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "embed", "Sec-Fetch-Site": "same-origin"}, false, answerPage, answerReasonNavigateNested},
	{"HEAD", "HEAD", map[string]string{"Accept": "text/html", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"}, false, answerPage, answerReasonHead},
	{"no fetch metadata, html", "GET", map[string]string{"Accept": "text/html"}, false, answerPage, answerReasonNoFetchMetadata},
	{"no fetch metadata, accept anything", "GET", map[string]string{"Accept": "*/*"}, false, answerPage, answerReasonNoFetchMetadata},
	{"no headers at all", "GET", map[string]string{}, false, answerPage, answerReasonNoFetchMetadata},
	{"Android WebView app marker", "GET", map[string]string{"Accept": "text/html", "X-Requested-With": "com.example.app"}, false, answerPage, answerReasonNoFetchMetadata},
	{"fetch metadata without a dest", "GET", map[string]string{"Accept": "*/*", "Sec-Fetch-Mode": "same-origin", "Sec-Fetch-Site": "same-origin"}, true, answerPage, answerReasonOther},
	// stream error
	{"websocket", "GET", map[string]string{"Upgrade": "websocket", "Connection": "Upgrade", "Sec-Fetch-Mode": "websocket", "Sec-Fetch-Site": "same-origin"}, false, answerStreamError, answerReasonStream},
}

func TestChallengeAnswers(t *testing.T) {
	for _, tc := range answerCases {
		t.Run(tc.name, func(t *testing.T) {
			r := challengeReq(tc.method, tc.hdr)
			var forwarded bool
			w := httptest.NewRecorder()
			require.NoError(t, newHandler().ServeHTTP(w, r, trackingNext(&forwarded)))

			require.False(t, forwarded, "a challenged request must never reach the next handler")
			require.NotContains(t, w.Body.String(), "UPSTREAM")

			vars := answerVars(r)
			require.Equal(t, tc.answer, vars[answerVarKey])
			require.Equal(t, tc.reason, vars[answerReasonVarKey])
			require.Equal(t, r.Header.Get("Sec-Fetch-Mode"), vars[fetchModeVarKey])
			require.Equal(t, r.Header.Get("Sec-Fetch-Dest"), vars[fetchDestVarKey])
			require.Equal(t, r.Header.Get("Sec-Fetch-Site"), vars[fetchSiteVarKey])
			wantPrefetch := "false"
			if tc.reason == answerReasonPrefetch || tc.reason == answerReasonPrerender || r.Header.Get("Sec-Purpose") != "" {
				wantPrefetch = "true"
			}
			require.Equal(t, wantPrefetch, vars[prefetchVarKey])
			require.Equal(t, sourceUnknown, caddyhttp.GetVar(r.Context(), sourceVarKey))

			outcome, reason := outcomeAndReason(r)
			// The headers as written with the status, not the recorder's live map.
			written := w.Result().Header
			switch tc.answer {
			case answerPlainError:
				// Status, body and content type are the plain error's own.
				require.Equal(t, http.StatusTooManyRequests, w.Code)
				require.Equal(t, plainErrorBody, w.Body.String())
				require.Equal(t, "application/json", written.Get("Content-Type"))
				// Never storable, and never served for the page's request.
				require.Equal(t, "private, no-store", written.Get("Cache-Control"))
				require.Equal(t, wantVary, written.Get("Vary"))
				// No token, no fallback cookie, no pass.
				require.Empty(t, w.Result().Cookies())
				switch tc.reason {
				case answerReasonFetchDestNonDocument, answerReasonAcceptNotHTML:
					// As before the answer reason existed: stored not_shown_api.
					require.Equal(t, "failed", outcome)
					require.Equal(t, reasonAPI, reason)
				default:
					// Got the page before: keeps issued_other, never a failure.
					require.Equal(t, "issued", outcome)
					require.Equal(t, reasonOther, reason)
				}
			case answerPage:
				require.Equal(t, http.StatusOK, w.Code)
				require.Contains(t, w.Body.String(), "apx-challenge")
				require.Equal(t, "private, no-store", written.Get("Cache-Control"))
				require.Equal(t, wantVary, written.Get("Vary"))
				require.Equal(t, "issued", outcome)
				require.Contains(t, []any{reasonDocument, reasonOther}, reason)
			case answerStreamError:
				require.Equal(t, http.StatusServiceUnavailable, w.Code)
				require.Equal(t, "failed", outcome)
				require.Equal(t, reasonStream, reason)
			}
		})
	}
}

// Every Sec-Purpose and Purpose line counts: a prerender token on a second
// line keeps the page, and a prefetch token on a second line is a prefetch.
func TestPurposeHeadersReadEveryLine(t *testing.T) {
	cases := []struct {
		name   string
		lines  map[string][]string
		answer string
		reason string
	}{
		{"prerender on the second Sec-Purpose line", map[string][]string{"Sec-Purpose": {"prefetch", "prefetch;prerender"}}, answerPage, answerReasonPrerender},
		{"prerender in Purpose after a Sec-Purpose prefetch", map[string][]string{"Sec-Purpose": {"prefetch"}, "Purpose": {"x", "prerender"}}, answerPage, answerReasonPrerender},
		{"prefetch on the second Sec-Purpose line", map[string][]string{"Sec-Purpose": {"anonymous-client-ip", "prefetch"}}, answerPlainError, answerReasonPrefetch},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := challengeReq("GET", map[string]string{"Accept": "text/html", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document", "Sec-Fetch-Site": "same-origin"})
			for k, vs := range tc.lines {
				for _, v := range vs {
					r.Header.Add(k, v)
				}
			}
			var forwarded bool
			w := httptest.NewRecorder()
			require.NoError(t, newHandler().ServeHTTP(w, r, trackingNext(&forwarded)))
			require.False(t, forwarded)
			vars := answerVars(r)
			require.Equal(t, tc.answer, vars[answerVarKey])
			require.Equal(t, tc.reason, vars[answerReasonVarKey])
			require.Equal(t, "true", vars[prefetchVarKey])
		})
	}
}

// The newer rules only ever move a request from the page to the plain error.
// With the fallback on, the plain error must still mint nothing: no token in
// the body, no fallback cookie, no recorded page issue.
func TestPlainErrorMintsNothingWithFallbackOn(t *testing.T) {
	h, _ := fbHandler(DefaultPassPolicy(), enabledFallback())
	hist := &difficultyHistory{}
	h.difficulties = hist
	for _, tc := range answerCases {
		if tc.answer != answerPlainError {
			continue
		}
		t.Run(tc.name, func(t *testing.T) {
			r := challengeReq(tc.method, tc.hdr)
			var forwarded bool
			w := httptest.NewRecorder()
			require.NoError(t, h.ServeHTTP(w, r, trackingNext(&forwarded)))
			require.False(t, forwarded)
			require.Equal(t, http.StatusTooManyRequests, w.Code)
			require.Equal(t, plainErrorBody, w.Body.String())
			require.Empty(t, w.Result().Cookies())
			require.False(t, hist.issuedWithin(fbDifficulty(h), staleDifficultyWindow), "a plain error issues no page")
		})
	}
}

func fbDifficulty(h *ChallengeHandler) int { return h.app.Difficulty() }

// A forged background header with a forged or stale pass cookie is still
// denied: the headers choose between denials, never between a denial and
// the origin.
func TestForgedHeadersWithBadCookieNeverForward(t *testing.T) {
	bad := []*http.Cookie{
		{Name: CookieName, Value: "forged"},
		{Name: CookieName, Value: IssueCookie("other-secret", "203.0.113.5", timeNowPlus10())},
		{Name: CookieName, Value: IssueCookie("h-secret", "198.51.100.7", timeNowPlus10())},
	}
	for _, tc := range answerCases {
		for i, c := range bad {
			r := challengeReq(tc.method, tc.hdr)
			r.AddCookie(c)
			var forwarded bool
			w := httptest.NewRecorder()
			require.NoError(t, newHandler().ServeHTTP(w, r, trackingNext(&forwarded)))
			require.False(t, forwarded, "%s, cookie %d", tc.name, i)
			require.NotEqual(t, "UPSTREAM", w.Body.String())
			require.NotEqual(t, "passed_recently", caddyhttp.GetVar(r.Context(), outcomeVarKey))
		}
	}
}

// A valid pass still forwards whatever the headers say, and records no
// answer: the answer vars belong to denials only.
func TestPassRecordsNoAnswer(t *testing.T) {
	r := challengeReq("GET", map[string]string{"X-Requested-With": "XMLHttpRequest", "Sec-Fetch-Dest": "empty", "Sec-Fetch-Site": "same-origin"})
	// Left by an earlier handler in the same request.
	caddyhttp.SetVar(r.Context(), answerVarKey, answerPlainError)
	caddyhttp.SetVar(r.Context(), answerReasonVarKey, answerReasonScriptMarked)
	caddyhttp.SetVar(r.Context(), fetchModeVarKey, "cors")
	caddyhttp.SetVar(r.Context(), fetchDestVarKey, "empty")
	caddyhttp.SetVar(r.Context(), fetchSiteVarKey, "same-origin")
	caddyhttp.SetVar(r.Context(), prefetchVarKey, "true")
	for k, v := range answerVars(r) {
		require.NotNil(t, v, "seeded %s", k)
	}
	r.AddCookie(&http.Cookie{Name: CookieName, Value: IssueCookie("h-secret", "203.0.113.5", timeNowPlus10())})
	var forwarded bool
	w := httptest.NewRecorder()
	require.NoError(t, newHandler().ServeHTTP(w, r, trackingNext(&forwarded)))
	require.True(t, forwarded)
	for k, v := range answerVars(r) {
		require.Nil(t, v, k)
	}
}

func TestFetchMetadataVarsAreSanitized(t *testing.T) {
	long := strings.Repeat("a", 100)
	r := challengeReq("GET", map[string]string{"Accept": "text/html", "Sec-Fetch-Mode": long, "Sec-Fetch-Dest": "doc\tument", "Sec-Fetch-Site": "same\x7forigin"})
	serveReq(t, newHandler(), r)
	vars := answerVars(r)
	require.Equal(t, long[:fetchMetadataMaxBytes], vars[fetchModeVarKey])
	require.Equal(t, "doc?ument", vars[fetchDestVarKey])
	require.Equal(t, "same?origin", vars[fetchSiteVarKey])
	require.Equal(t, "caf??", sanitizeFetchMetadata("café"))
	require.Equal(t, "same-origin", sanitizeFetchMetadata("same-origin"))
}
