// Package vm holds the real-VM scenario tests for Step 10.
//
// Each scenario boots a real Ubuntu 22.04 or 24.04 guest under QEMU/KVM,
// installs the rewind binary built by this same checkout, and drives it
// exactly as an operator would: snapshot, mutate the box, snapshot
// again, read `rewind diff --json`, act on `rewind revert --json`, and
// check the box is still reachable. See
// .claude/rules/testing.md for what each scenario proves and BUILD-PLAN-rewind.md
// Step 10 for the original scenario list.
//
// Everything in this package except this file is gated behind the
// "integration" build tag (`go test -tags=integration ./test/vm/...`,
// or `make integration`), since it requires /dev/kvm, qemu-system-x86_64,
// qemu-img, and cloud-localds or genisoimage on the host running the
// test — none of which the plain `go test ./...` job may assume.
package vm
