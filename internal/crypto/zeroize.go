package crypto

import "runtime"

// Zero overwrites b with zeros to reduce the window during which sensitive
// bytes live in memory. This is best-effort: Go's GC may have already moved
// the backing array, and the compiler may elide writes it proves are dead.
// Callers should pass the owning variable to runtime.KeepAlive immediately
// after to reduce (not eliminate) the chance of dead-store elimination.
func Zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
	runtime.KeepAlive(b)
}
