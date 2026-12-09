module github.com/PolcioHubi/bmw-ai-bridge/tests/e2e

go 1.22

// Pinned deliberately: playwright-go v0.6100.0 and later renamed the module path to
// github.com/mxschmitt/playwright-go, so `go mod tidy` without this pin resolves to a version whose
// declared path no longer matches the import and the package stops resolving. v0.5200.0 is also the
// version the CI image assembles a driver for (tests/e2e/ci/Containerfile).
require github.com/playwright-community/playwright-go v0.5200.0

require (
	github.com/deckarep/golang-set/v2 v2.7.0 // indirect
	github.com/go-jose/go-jose/v3 v3.0.4 // indirect
	github.com/go-stack/stack v1.8.1 // indirect
)
