module ublproxy

go 1.27.0

// Keep verifying upstream servers against the system trust store on Windows and
// macOS, even when SSL_CERT_FILE or SSL_CERT_DIR is set (Go 1.27 changed this).
godebug x509sslcertoverrideplatform=0

require (
	github.com/andybalholm/brotli v1.2.0
	github.com/fxamacker/cbor/v2 v2.9.0
	github.com/klauspost/compress v1.18.4
	github.com/miekg/dns v1.1.72
	github.com/skip2/go-qrcode v0.0.0-20200617195104-da1b6568686e
	github.com/urfave/cli/v3 v3.6.2
	golang.org/x/net v0.51.0
	modernc.org/sqlite v1.46.1
)

require (
	github.com/dustin/go-humanize v1.0.1 // indirect
	github.com/google/uuid v1.6.0 // indirect
	github.com/mattn/go-isatty v0.0.20 // indirect
	github.com/ncruces/go-strftime v1.0.0 // indirect
	github.com/remyoudompheng/bigfft v0.0.0-20230129092748-24d4a6f8daec // indirect
	github.com/x448/float16 v0.8.4 // indirect
	golang.org/x/exp v0.0.0-20251023183803-a4bb9ffd2546 // indirect
	golang.org/x/mod v0.31.0 // indirect
	golang.org/x/sync v0.19.0 // indirect
	golang.org/x/sys v0.41.0 // indirect
	golang.org/x/tools v0.40.0 // indirect
	modernc.org/libc v1.67.6 // indirect
	modernc.org/mathutil v1.7.1 // indirect
	modernc.org/memory v1.11.0 // indirect
)
