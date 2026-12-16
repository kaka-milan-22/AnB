package access

import (
	"bufio"
	"crypto/tls"
	"time"
)

func (s *Service) prepare(*transaction, time.Time) bool     { return false }
func (s *Service) verify(*transaction, time.Time) bool      { return false }
func authorize(*transaction, *tls.Conn, *bufio.Reader) bool { return false }
