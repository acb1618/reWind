# Go style rules

- No `panic` outside `main`. A library or internal package returns an error;
  only the top-level command entrypoint may panic (and then only for truly
  unrecoverable startup failure, not runtime conditions).
- Wrap errors with `%w`, always, so `errors.Is`/`errors.As` work across
  package boundaries.
- Tests are table-driven.
- No naked returns.
- Every exported symbol is documented.
