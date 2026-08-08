package collector

import (
	"context"
	"io"
	"net/http"
	"strings"
)

// fakeRunner and fakeHTTPDoer exist ONLY in _test.go files, per the
// mission's rule that mock/stub/fake are permitted solely in unit tests of
// the code, never in the measurement path (collector.go's ExecRunner and
// TransparencyCollector's *http.Client are what production actually uses).
type fakeRunner struct {
	stdout []byte
	stderr []byte
	err    error
	calls  [][]string
}

func (f *fakeRunner) Run(_ context.Context, name string, args ...string) ([]byte, []byte, error) {
	f.calls = append(f.calls, append([]string{name}, args...))
	return f.stdout, f.stderr, f.err
}

type fakeHTTPDoer struct {
	status int
	body   string
	err    error
}

func (f *fakeHTTPDoer) Do(req *http.Request) (*http.Response, error) {
	if f.err != nil {
		return nil, f.err
	}
	return &http.Response{
		StatusCode: f.status,
		Body:       io.NopCloser(strings.NewReader(f.body)),
	}, nil
}
