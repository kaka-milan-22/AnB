package access

import (
	"bufio"
	"crypto/tls"
	"encoding/json/v2"
	"errors"
	"net"
	"time"
)

// Call performs one operation on a fresh connection. No retries after writing.
func Call(addr string, cfg *tls.Config, r Request, p Provider) (Response, error) {
	if !r.valid() {
		return Response{}, errors.New("invalid v4 request")
	}
	b, e := json.Marshal(r)
	if e != nil || len(b) >= maxFrame {
		return Response{}, errors.New("invalid frame")
	}
	c, e := tls.DialWithDialer(&net.Dialer{Timeout: 45 * time.Second}, "tcp", addr, cfg)
	if e != nil {
		return Response{}, e
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(140 * time.Second))
	rd := bufio.NewReaderSize(c, 8<<20)
	for step := 0; step < 2; step++ {
		if _, e = c.Write(append(b, '\n')); e != nil {
			return Response{}, errors.New("OUTCOME_UNKNOWN")
		}
		line, e := rd.ReadSlice('\n')
		var out Response
		if e != nil {
			return Response{}, errors.New("connection closed, check registration or OUTCOME_UNKNOWN")
		}
		if Decode(line, &out) != nil || out.Version != Version {
			return Response{}, errors.New("v4 Bob required")
		}
		if out.Error != "" {
			return Response{}, errors.New(out.Error)
		}
		if out.Challenge == nil {
			if out.Status == "" || out.Role == "human" && r.sensitive() && step == 0 || out.Role != "human" && out.Plaintext != "" {
				return Response{}, denied
			}
			return out, nil
		}
		if step != 0 {
			return Response{}, denied
		}
		proof, e := out.Challenge.approve(c, cfg, r, p)
		if e != nil {
			return Response{}, e
		}
		b, e = json.Marshal(proof)
		if e != nil {
			return Response{}, e
		}
	}
	return Response{}, denied
}
