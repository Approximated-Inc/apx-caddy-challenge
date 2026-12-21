package apxchallenge

import (
	"net/http"
	"strings"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

// Request vars that say which answer a challenged request got and why. They
// sit beside apx_challenge_outcome, apx_challenge_reason and
// apx_challenge_source and add no value to them: the page records
// issued/document or issued/other, the plain error failed/api for the two
// older rules and issued/other for the newer ones (divertedReason), so the
// stored outcomes stay closed.
const (
	answerVarKey       = "apx_challenge_answer"        // page | plain_error | stream_error
	answerReasonVarKey = "apx_challenge_answer_reason" // one of the answerReason* values
	fetchModeVarKey    = "apx_challenge_fetch_mode"    // raw Sec-Fetch-Mode, sanitized, "" when absent
	fetchDestVarKey    = "apx_challenge_fetch_dest"    // raw Sec-Fetch-Dest, sanitized, "" when absent
	fetchSiteVarKey    = "apx_challenge_fetch_site"    // raw Sec-Fetch-Site, sanitized, "" when absent
	prefetchVarKey     = "apx_challenge_prefetch"      // "true" when Sec-Purpose or Purpose names prefetch or prerender, else "false"
)

// The answers a challenged request can get. None reaches the origin.
const (
	answerPage        = "page"         // 200 HTML challenge page
	answerPlainError  = "plain_error"  // 429 {"error":"challenge_required"}: no page, no token, no cookie
	answerStreamError = "stream_error" // 503 Retry-After to a WebSocket or SSE request
)

// Why a challenged request got its answer. For the plain error the first
// matching rule wins, in this order: the two rules that predate the reason
// (fetch_dest_non_document, accept_not_html), then the newer ones (prefetch,
// script_marked, same_site). A newer reason therefore always marks a request
// that got the page before it.
const (
	// plain_error
	answerReasonFetchDestNonDocument = "fetch_dest_non_document" // Sec-Fetch-Mode cors or no-cors, Sec-Fetch-Dest present and not document
	answerReasonAcceptNotHTML        = "accept_not_html"         // Accept present, without text/html or */*
	answerReasonPrefetch             = "prefetch"                // Sec-Purpose or Purpose contains prefetch, and neither contains prerender
	answerReasonScriptMarked         = "script_marked"           // X-Requested-With: XMLHttpRequest, or Sec-Fetch-Dest script|style|image|font|empty; never a navigation
	answerReasonSameSite             = "same_site"               // Sec-Fetch-Site same-origin or same-site, Sec-Fetch-Dest present and not document, not a frame
	// page
	answerReasonPrerender        = "prerender"         // Sec-Purpose or Purpose contains prerender (checked after the two older plain-error rules)
	answerReasonHead             = "head"              // HEAD request
	answerReasonNoFetchMetadata  = "no_fetch_metadata" // no Sec-Fetch-Mode, -Dest or -Site
	answerReasonNavigateDocument = "navigate_document" // Sec-Fetch-Dest document, or Sec-Fetch-Mode navigate without a nested destination
	answerReasonNavigateNested   = "navigate_nested"   // a frame: Sec-Fetch-Dest iframe or frame, or Sec-Fetch-Mode navigate to another destination (embed, object, ...)
	answerReasonOther            = "other"             // anything else that keeps the page
	// stream_error
	answerReasonStream = "websocket_sse"
)

// fetchMetadataMaxBytes caps each raw header recorded in a var. Real values
// are short tokens ("same-origin", "serviceworker"); the header is
// client-supplied, so the cap keeps the recorded width bounded.
const fetchMetadataMaxBytes = 32

// scriptMarkedDests are Sec-Fetch-Dest values no browser renders as a page.
var scriptMarkedDests = map[string]bool{
	"script": true, "style": true, "image": true, "font": true, "empty": true,
}

// frameDests are Sec-Fetch-Dest values of a navigation into a frame.
var frameDests = map[string]bool{"iframe": true, "frame": true}

// divertedReason reports a plain-error reason added with the answer vars.
// Those requests got the page before, so they keep the outcome a page
// records (issued/other, stored issued_other, request_event disposition
// challenge_issued) and never count as a challenge failure. The two older
// rules keep failed/api (stored not_shown_api).
func divertedReason(reason string) bool {
	switch reason {
	case answerReasonPrefetch, answerReasonScriptMarked, answerReasonSameSite:
		return true
	}
	return false
}

// challengeAnswer is the answer a challenged request without a valid pass
// cookie gets, and why. It decides only between denials: every answer it
// returns ends the request in the challenge handler.
type challengeAnswer struct {
	plain  bool
	reason string
}

// classifyChallenge decides between the challenge page and the plain error
// for a request that is not WebSocket or SSE. Headers only choose which
// denial is served, so a forged header can earn a client nothing beyond the
// plain error: no token, no fallback cookie, no pass.
func classifyChallenge(r *http.Request) challengeAnswer {
	mode := r.Header.Get("Sec-Fetch-Mode")
	dest := r.Header.Get("Sec-Fetch-Dest")
	site := r.Header.Get("Sec-Fetch-Site")
	subresource := dest != "" && dest != "document"

	// The two rules that predate the reason (isLikelyAPIClient).
	if (mode == "cors" || mode == "no-cors") && subresource {
		return challengeAnswer{true, answerReasonFetchDestNonDocument}
	}
	// Media types are case-insensitive, so Text/HTML is still HTML.
	if accept := strings.ToLower(r.Header.Get("Accept")); accept != "" && !strings.Contains(accept, "text/html") && !strings.Contains(accept, "*/*") {
		return challengeAnswer{true, answerReasonAcceptNotHTML}
	}
	// A prerender keeps the page. Chrome activates a prerendered page without
	// refetching its frames, so a 429 to a frame inside it would be what the
	// visitor sees, with no challenge to solve.
	if isPrerender(r) {
		return challengeAnswer{false, answerReasonPrerender}
	}
	// A pure prefetch: Chrome drops a non-2xx prefetch and makes the real
	// navigation, and that one gets the page.
	if isPrefetch(r) {
		return challengeAnswer{true, answerReasonPrefetch}
	}
	// A navigation keeps the page over a script marker: a proxy or extension
	// can add X-Requested-With to every request, and a visitor must still be
	// able to solve the challenge it navigated to.
	navigation := mode == "navigate" || dest == "document" || frameDests[dest]
	if !navigation && (strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Requested-With")), "XMLHttpRequest") || scriptMarkedDests[dest]) {
		return challengeAnswer{true, answerReasonScriptMarked}
	}
	// Same-site sub-requests. A frame keeps the page, by destination or by
	// navigation mode, whichever is present: a visitor can solve it there,
	// and a frame on a path-scoped challenge would otherwise never clear.
	if (site == "same-origin" || site == "same-site") && subresource && !frameDests[dest] && mode != "navigate" {
		return challengeAnswer{true, answerReasonSameSite}
	}

	switch {
	case r.Method == http.MethodHead:
		return challengeAnswer{false, answerReasonHead}
	case mode == "" && dest == "" && site == "":
		return challengeAnswer{false, answerReasonNoFetchMetadata}
	case dest == "document" || (mode == "navigate" && dest == ""):
		return challengeAnswer{false, answerReasonNavigateDocument}
	case mode == "navigate" || frameDests[dest]:
		return challengeAnswer{false, answerReasonNavigateNested}
	default:
		return challengeAnswer{false, answerReasonOther}
	}
}

// setAnswer records the answer, its reason and the request's fetch metadata.
// Call it after setOutcome / setOutcomeReason, which clear these vars.
func setAnswer(r *http.Request, answer, reason string) {
	ctx := r.Context()
	caddyhttp.SetVar(ctx, answerVarKey, answer)
	caddyhttp.SetVar(ctx, answerReasonVarKey, reason)
	caddyhttp.SetVar(ctx, fetchModeVarKey, sanitizeFetchMetadata(r.Header.Get("Sec-Fetch-Mode")))
	caddyhttp.SetVar(ctx, fetchDestVarKey, sanitizeFetchMetadata(r.Header.Get("Sec-Fetch-Dest")))
	caddyhttp.SetVar(ctx, fetchSiteVarKey, sanitizeFetchMetadata(r.Header.Get("Sec-Fetch-Site")))
	prefetch := "false"
	if isPrefetch(r) {
		prefetch = "true"
	}
	caddyhttp.SetVar(ctx, prefetchVarKey, prefetch)
}

// clearAnswer deletes the answer vars, so an outcome without an answer (a
// pass, a verify failure) never carries a stale one from an earlier handler.
func clearAnswer(r *http.Request) {
	ctx := r.Context()
	for _, k := range [...]string{answerVarKey, answerReasonVarKey, fetchModeVarKey, fetchDestVarKey, fetchSiteVarKey, prefetchVarKey} {
		caddyhttp.SetVar(ctx, k, nil) // nil deletes the var
	}
}

// sanitizeFetchMetadata keeps a raw header value printable and bounded: bytes
// outside visible ASCII become '?', and the value is cut at
// fetchMetadataMaxBytes.
func sanitizeFetchMetadata(v string) string {
	if len(v) > fetchMetadataMaxBytes {
		v = v[:fetchMetadataMaxBytes]
	}
	for i := 0; i < len(v); i++ {
		if v[i] < 0x21 || v[i] > 0x7e {
			b := []byte(v)
			for j := i; j < len(b); j++ {
				if b[j] < 0x21 || b[j] > 0x7e {
					b[j] = '?'
				}
			}
			return string(b)
		}
	}
	return v
}

// challengeVary names every request header classifyChallenge reads, so a
// cache that ignores no-store still cannot serve one answer for the other.
const challengeVary = "Accept, Sec-Fetch-Mode, Sec-Fetch-Dest, Sec-Fetch-Site, Sec-Purpose, Purpose, X-Requested-With"
