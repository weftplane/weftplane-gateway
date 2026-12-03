package adapter

import (
	"bufio"
	"bytes"
	"io"
	"net/http"
	"strings"
)

// sseResp is the Stream implementation over a streaming provider body:
// Next yields each "data:" payload (§5.2 SSE pass-through). It never
// buffers the whole body — the router tees chunks to the client as they
// arrive, so proxy overhead stays out of the hot path (§3.4).
type sseResp struct {
	resp    *http.Response
	br      *bufio.Reader
	started bool
	closed  bool
	data    bytes.Buffer
	sawData bool
}

func newSSEResp(resp *http.Response) *sseResp {
	return &sseResp{resp: resp, br: bufio.NewReaderSize(resp.Body, 32<<10)}
}

// Next implements Stream.
func (s *sseResp) Next() ([]byte, error) {
	if s.closed {
		return nil, io.EOF
	}
	if !s.started {
		s.started = true
		// Dispatch on the first line: SSE-shaped bodies stream through the
		// event state machine; anything else (provider error JSON, missing
		// content type) surfaces as one synthetic payload so the tee still
		// scans it for usage and the client receives the bytes verbatim.
		line, err := s.br.ReadString('\n')
		if err != nil && err != io.EOF {
			return nil, err
		}
		trimmed := strings.TrimRight(line, "\r\n")
		if !isSSELine(trimmed) {
			rest, rerr := io.ReadAll(s.br)
			if rerr != nil && rerr != io.EOF {
				return nil, rerr
			}
			return append([]byte(trimmed), rest...), nil
		}
		if payload, ok := s.feed(trimmed); ok {
			return payload, nil
		}
		if err == io.EOF {
			if s.sawData {
				return s.take(), nil
			}
			return nil, io.EOF
		}
	}
	for {
		line, err := s.br.ReadString('\n')
		trimmed := strings.TrimRight(line, "\r\n")
		if payload, ok := s.feed(trimmed); ok {
			return payload, nil
		}
		if err != nil {
			if err == io.EOF {
				if s.sawData {
					return s.take(), nil
				}
				return nil, io.EOF
			}
			return nil, err
		}
	}
}

// feed processes one raw SSE line; ok reports a completed event payload.
func (s *sseResp) feed(line string) ([]byte, bool) {
	switch {
	case strings.HasPrefix(line, "data:"):
		if s.data.Len() > 0 {
			s.data.WriteByte('\n')
		}
		s.data.WriteString(strings.TrimPrefix(strings.TrimPrefix(line, "data:"), " "))
		s.sawData = true
	case line == "":
		if s.sawData {
			return s.take(), true
		}
	default:
		// event:, id:, retry:, comments — irrelevant to usage scanning
	}
	return nil, false
}

func (s *sseResp) take() []byte {
	payload := make([]byte, s.data.Len())
	copy(payload, s.data.Bytes())
	s.data.Reset()
	s.sawData = false
	return payload
}

// isSSELine reports whether a first line looks like an SSE stream.
func isSSELine(line string) bool {
	return line == "" ||
		strings.HasPrefix(line, "data:") ||
		strings.HasPrefix(line, "event:") ||
		strings.HasPrefix(line, "id:") ||
		strings.HasPrefix(line, "retry:") ||
		strings.HasPrefix(line, ":")
}

// Close implements Stream.
func (s *sseResp) Close() error {
	if s.closed {
		return nil
	}
	s.closed = true
	return s.resp.Body.Close()
}

// MergeStreamUsage folds a streamed chunk's usage into dst (§5.2
// final-chunk aware): each field takes the last non-zero value reported —
// Anthropic reports input tokens once in message_start and cumulative
// output in message_delta; OpenAI reports the full block on the final
// chunk. ProviderRequestID follows the same last-non-empty rule.
func MergeStreamUsage(dst *Usage, u Usage) {
	if u.TokensIn > 0 {
		dst.TokensIn = u.TokensIn
	}
	if u.TokensOut > 0 {
		dst.TokensOut = u.TokensOut
	}
	if u.CacheReadTokens > 0 {
		dst.CacheReadTokens = u.CacheReadTokens
	}
	if u.CacheWriteTokens > 0 {
		dst.CacheWriteTokens = u.CacheWriteTokens
	}
	if u.ProviderRequestID != "" {
		dst.ProviderRequestID = u.ProviderRequestID
	}
	dst.Source = u.Source
}
