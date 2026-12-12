package model

import "strconv"

// RCode gives DNS response codes the names that dig and most documentation use.
func RCode(n int) string {
	names := [...]string{"NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED"}
	if n >= 0 && n < len(names) {
		return names[n]
	}
	return "RCODE" + strconv.Itoa(n)
}
