package main

import (
	"fmt"
	"io"
)

// reportWriter accumulates a multi-line report, remembering the first
// write error so a caller checks once at the end rather than after
// every line.
//
// A report is written as one piece of prose, and the alternative —
// checking each Fprintf — would put an error branch between every two
// sentences of it. Losing stdout partway through printing is one
// condition, not thirty, and this reports it as one.
type reportWriter struct {
	w   io.Writer
	err error
}

func newReportWriter(w io.Writer) *reportWriter { return &reportWriter{w: w} }

func (r *reportWriter) printf(format string, args ...any) {
	if r.err != nil {
		return
	}
	_, r.err = fmt.Fprintf(r.w, format, args...)
}

func (r *reportWriter) println(args ...any) {
	if r.err != nil {
		return
	}
	_, r.err = fmt.Fprintln(r.w, args...)
}

// Err returns the first write failure, if there was one.
func (r *reportWriter) Err() error { return r.err }
