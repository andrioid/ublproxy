package main

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

var nonPublicListRanges = func() []netip.Prefix {
	var result []netip.Prefix
	for _, cidr := range []string{"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4", "2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20"} {
		result = append(result, netip.MustParsePrefix(cidr))
	}
	return result
}()

func publicListAddress(ip net.IP) bool {
	a, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	a = a.Unmap()
	if !a.IsGlobalUnicast() || a.IsPrivate() || a.IsLinkLocalUnicast() {
		return false
	}
	// Non-global IPv6 ranges (including translation/local-use ranges) are not
	// public subscription destinations. Never reinterpret an embedded IPv4 here.
	if a.Is6() && !netip.MustParsePrefix("2000::/3").Contains(a) {
		return false
	}
	for _, prefix := range nonPublicListRanges {
		if prefix.Contains(a) {
			return false
		}
	}
	return true
}

func validateNetworkURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") || u.Opaque != "" {
		return fmt.Errorf("subscription must be a public HTTP(S) URL")
	}
	if u.User != nil {
		return fmt.Errorf("subscription URL must not include credentials")
	}
	if strings.Contains(u.Hostname(), "%") {
		return fmt.Errorf("subscription must not use a scoped address")
	}
	if ip := net.ParseIP(u.Hostname()); ip != nil && !publicListAddress(ip) {
		return fmt.Errorf("subscription destination must be public; configure LAN lists through deployment")
	}
	return nil
}

// NET-07: validate every redirect and DNS answer at connection time, then dial
// the checked IP itself. Resolving once during creation cannot prevent rebinding.
// No environment proxy: it would perform a second, unchecked name resolution.
func networkListClient(lookup func(context.Context, string) ([]net.IPAddr, error), dial func(context.Context, string, string) (net.Conn, error)) *http.Client {
	if lookup == nil {
		lookup = net.DefaultResolver.LookupIPAddr
	}
	if dial == nil {
		dial = (&net.Dialer{Timeout: 5 * time.Second}).DialContext
	}
	transport := &http.Transport{TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 5 * time.Second, DisableKeepAlives: true}
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		ips, err := lookup(ctx, host)
		if err != nil {
			return nil, err
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("subscription destination has no addresses")
		}
		for _, ip := range ips {
			if ip.Zone != "" || !publicListAddress(ip.IP) {
				return nil, fmt.Errorf("subscription destination must be public")
			}
		}
		var last error
		for _, ip := range ips {
			conn, err := dial(ctx, network, net.JoinHostPort(ip.IP.String(), port))
			if err == nil {
				return conn, nil
			}
			last = err
		}
		return nil, last
	}
	return &http.Client{Transport: transport, Timeout: 5 * time.Second, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return fmt.Errorf("too many subscription redirects")
		}
		return validateNetworkURL(req.URL.String())
	}}
}
